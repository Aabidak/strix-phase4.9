#!/usr/bin/env python3
"""
STRIX Phase 4.9 — Offline 6-Challenge Student CTF Practice Pack (`ctf/ctf_practice_pack.py`).

Generates 6 self-contained, authorized educational CTF challenges locally so students can
immediately test `strix-ctf solve`, `strix-ctf decode`, and `strix-ctf inspect` offline:
  1. Crypto — Multi-layer Encoding (Base64 -> Hex -> ROT13)
  2. Crypto — Repeating-Key XOR Crib-Drag
  3. Crypto — Weak Small-e RSA (e=3, m^3 < n)
  4. Stego  — Invisible Zero-Width Unicode Steganography
  5. Network/Forensics — Valid PCAP Capture with Cleartext HTTP Exfiltration
  6. Reverse Engineering — Obfuscated JavaScript Byte-Array + fromCharCode

All flags are synthetic educational tokens; manifest stores blind SHA-256 hashes only.
"""
from __future__ import annotations

import base64
import codecs
import hashlib
import json
import struct
import time
from pathlib import Path
from typing import Any


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _build_minimal_pcap(payload_bytes: bytes) -> bytes:
    """Create a standard little-endian PCAP file with a single Ethernet/IPv4/TCP/HTTP packet."""
    # Global header (24 bytes): magic, v2.4, tz=0, sigfigs=0, snaplen=65535, linktype=1 (Ethernet)
    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    # Minimal Ethernet (14) + IPv4 (20) + TCP (20) headers + HTTP payload
    eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
    tcp_hdr = struct.pack("!HHIIBBHHH", 54321, 80, 1, 1, 0x50, 0x18, 8192, 0, 0)
    ip_total = 20 + len(tcp_hdr) + len(payload_bytes)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 1, 0, 64, 6, 0, b"\x7f\x00\x00\x01", b"\x7f\x00\x00\x01")
    pkt = eth + ip_hdr + tcp_hdr + payload_bytes
    ts = int(time.time())
    phdr = struct.pack("<IIII", ts, 0, len(pkt), len(pkt))
    return ghdr + phdr + pkt


def _encode_zero_width(cover_text: str, secret: str) -> str:
    bits = "".join(f"{ord(c):08b}" for c in secret)
    zw = "".join("\u200b" if b == "0" else "\u200c" for b in bits)
    return cover_text + zw + "\n"


def generate_practice_pack(out_dir: Path) -> dict[str, Any]:
    """Generate the 6 offline CTF practice challenges inside out_dir."""
    out_dir.mkdir(parents=True, exist_ok=True)
    challenges: list[dict[str, Any]] = []

    # 1. Layered Crypto: ROT13 -> Hex -> Base64
    f1 = "CTF{phase49_layered_crypto_mastery}"
    layer1 = codecs.encode(f1, "rot_13")
    layer2 = layer1.encode("utf-8").hex()
    layer3 = base64.b64encode(layer2.encode("utf-8")).decode("ascii")
    p1 = out_dir / "01_crypto_layered.txt"
    p1.write_text(f"Intercepted transmission:\n{layer3}\n", encoding="utf-8")
    challenges.append({
        "id": "PRAC-01",
        "title": "Layered Cipher Relay",
        "category": "cryptography",
        "artifact": str(p1),
        "expected_flag_sha256": _sha256(f1),
        "hint": "Peel encoding layers one by one (Base64, Hex, ROT13).",
    })

    # 2. Repeating-Key XOR
    f2 = "CTF{phase49_repeating_xor_crib_win}"
    key2 = b"strix"
    ct2 = bytes(b ^ key2[i % len(key2)] for i, b in enumerate(f2.encode("utf-8"))).hex()
    p2 = out_dir / "02_crypto_xor.txt"
    p2.write_text(f"Ciphertext (hex):\n{ct2}\n", encoding="utf-8")
    challenges.append({
        "id": "PRAC-02",
        "title": "Repeating XOR Vault",
        "category": "cryptography",
        "artifact": str(p2),
        "expected_flag_sha256": _sha256(f2),
        "hint": "Known-plaintext crib drag using 'CTF{' recovers the 5-byte repeating key.",
    })

    # 3. Small-e RSA (e=3, m^3 < n)
    f3 = "CTF{phase49_small_e_rsa}"
    m3 = int.from_bytes(f3.encode("utf-8"), "big")
    e3 = 3
    c3 = pow(m3, e3)
    # 2048-bit-like synthetic modulus strictly larger than m^3
    n3 = c3 + 10**40 + 7
    p3 = out_dir / "03_crypto_weak_rsa.txt"
    p3.write_text(f"n = {n3}\ne = {e3}\nc = {c3}\n", encoding="utf-8")
    challenges.append({
        "id": "PRAC-03",
        "title": "Cube Root RSA",
        "category": "cryptography",
        "artifact": str(p3),
        "expected_flag_sha256": _sha256(f3),
        "hint": "Public exponent e=3 with no padding means m^3 < n — take exact cube root.",
    })

    # 4. Zero-Width Unicode Stego
    f4 = "CTF{phase49_invisible_unicode_stego}"
    p4 = out_dir / "04_stego_zerowidth.txt"
    p4.write_text(
        _encode_zero_width("Welcome to STRIX Academy! Nothing suspicious to see on this line.", f4),
        encoding="utf-8",
    )
    challenges.append({
        "id": "PRAC-04",
        "title": "Invisible Ink Note",
        "category": "steganography",
        "artifact": str(p4),
        "expected_flag_sha256": _sha256(f4),
        "hint": "Inspect raw Unicode code points for U+200B / U+200C zero-width binary encoding.",
    })

    # 5. Network PCAP Capture
    f5 = "CTF{phase49_pcap_cleartext_http}"
    http_req = (
        f"GET /secret-drop?token={f5} HTTP/1.1\r\n"
        "Host: lab.local\r\n"
        "User-Agent: StudentProbe/1.0\r\n\r\n"
    ).encode("ascii")
    p5 = out_dir / "05_network_capture.pcap"
    p5.write_bytes(_build_minimal_pcap(http_req))
    challenges.append({
        "id": "PRAC-05",
        "title": "Cleartext Packet Drop",
        "category": "network_analysis",
        "artifact": str(p5),
        "expected_flag_sha256": _sha256(f5),
        "hint": "Inspect HTTP payloads in the PCAP using tshark or STRIX pure-Python PCAP parser.",
    })

    # 6. Obfuscated JS Reverse Engineering
    f6 = "CTF{phase49_js_static_re_clean}"
    codes6 = ", ".join(str(ord(c)) for c in f6)
    p6 = out_dir / "06_re_obfuscated.js"
    p6.write_text(
        "// Student RE practice script (do not execute untrusted code — analyze statically!)\n"
        f"function verify(input) {{\n"
        f"  const target = String.fromCharCode({codes6});\n"
        f"  return input === target;\n"
        f"}}\n",
        encoding="utf-8",
    )
    challenges.append({
        "id": "PRAC-06",
        "title": "Client-Side JS Gatekeeper",
        "category": "reverse_engineering",
        "artifact": str(p6),
        "expected_flag_sha256": _sha256(f6),
        "hint": "Statically decode String.fromCharCode(...) character codes.",
    })

    manifest = {
        "pack": "STRIX Phase 4.9 Student CTF Practice Pack",
        "challenge_count": len(challenges),
        "output_dir": str(out_dir),
        "challenges": challenges,
    }
    (out_dir / "practice_manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest
