#!/usr/bin/env python3
"""
STRIX Phase 4.9 — Pro CTF Solver Suite (`ctf/ctf_solvers_pro.py`).

Pure-Python + optional Kali-tool enhanced solvers covering:
  - Recursive multi-layer encoding & classical cipher decoding (with exact step chain)
  - Single-byte & repeating-key XOR crib-dragging + Vigenere crib breaking
  - Weak RSA attack suite (small-e k-th root, Fermat, Pollard rho, Wiener, common modulus)
  - Advanced Steganography (Zero-Width Unicode, Whitespace, PNG zTXt/tEXt/iTXt, multi-channel LSB, WAV LSB)
  - Deep Forensics (magic-byte mismatch, ZIP/GZIP/TAR/PDF/DOCX/SQLite/Git, pure-Python PCAP/PCAPNG)
  - Web CTF auditing (JWT decode/audit, HTML comments, JS endpoint/secret scraping, cookie auto-decode)
  - Binary/Pwn static triage (ELF NX/PIE/Canary/RELRO/win-symbols + De Bruijn cyclic generator/finder)
  - Reverse Engineering static deobfuscation (Python .pyc disassembly, JS fromCharCode/atob, byte arrays)
  - OSINT metadata intelligence (EXIF/GPS, PDF properties, emails/URLs/hashes)

Authorized educational & CTF use only. Zero arbitrary host binary execution.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import dis
import gzip
import hashlib
import html
import io
import json
import marshal
import math
import os
import re
import sqlite3
import struct
import subprocess
import tarfile
import urllib.parse
import wave
import zipfile
import zlib
from pathlib import Path
from typing import Any

COMMON_CTF_CRIBS: tuple[str, ...] = (
    "CTF{",
    "FLAG{",
    "flag{",
    "picoCTF{",
    "HTB{",
    "THM{",
    "DUCTF{",
    "CSAW{",
    "UIUCTF{",
    "SECCON{",
)

_MORSE_MAP: dict[str, str] = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
    "---..": "8", "----.": "9", "..--.-": "_", "-.-.--": "!", "-....-": "-",
    ".--.-.": "@", ".-.-.-": ".", "--..--": ",",
}

_MAGIC_SIGS: tuple[tuple[bytes, str, str], ...] = (
    (b"\x89PNG\r\n\x1a\n", "png", "PNG image"),
    (b"\xff\xd8\xff", "jpg", "JPEG image"),
    (b"GIF87a", "gif", "GIF87a image"),
    (b"GIF89a", "gif", "GIF89a image"),
    (b"PK\x03\x04", "zip", "ZIP archive (or DOCX/XLSX/JAR/APK)"),
    (b"\x1f\x8b\x08", "gz", "GZIP compressed data"),
    (b"BZh", "bz2", "BZIP2 compressed data"),
    (b"\xfd7zXZ\x00", "xz", "XZ compressed data"),
    (b"%PDF-", "pdf", "PDF document"),
    (b"\x7fELF", "elf", "ELF binary"),
    (b"MZ", "pe", "PE/DOS executable"),
    (b"SQLite format 3\x00", "sqlite", "SQLite 3 database"),
    (b"\xd4\xc3\xb2\xa1", "pcap", "PCAP capture (little-endian)"),
    (b"\xa1\xb2\xc3\xd4", "pcap", "PCAP capture (big-endian)"),
    (b"\x0a\x0d\x0d\x0a", "pcapng", "PCAPNG capture"),
    (b"RIFF", "wav", "RIFF/WAV/AVI multimedia"),
)


def is_printable_text(s: str, min_ratio: float = 0.85) -> bool:
    if not s:
        return False
    printable = sum(1 for ch in s if (32 <= ord(ch) <= 126) or ch in "\r\n\t")
    return (printable / max(1, len(s))) >= min_ratio


def _has_flag_hint(s: str) -> bool:
    return any(crib in s for crib in COMMON_CTF_CRIBS) or bool(re.search(r"[A-Za-z0-9_]{2,16}\{[^}\r\n]{3,128}\}", s))


# ==============================================================================
# 1. RECURSIVE MULTI-LAYER DECODER & CLASSICAL CIPHERS
# ==============================================================================

def _atbash(s: str) -> str:
    out = []
    for c in s:
        if "a" <= c <= "z":
            out.append(chr(ord("z") - (ord(c) - ord("a"))))
        elif "A" <= c <= "Z":
            out.append(chr(ord("Z") - (ord(c) - ord("A"))))
        else:
            out.append(c)
    return "".join(out)


def _rot47(s: str) -> str:
    return "".join(chr(33 + ((ord(c) - 33 + 47) % 94)) if 33 <= ord(c) <= 126 else c for c in s)


def _caesar(s: str, shift: int) -> str:
    out = []
    for c in s:
        if "a" <= c <= "z":
            out.append(chr((ord(c) - 97 + shift) % 26 + 97))
        elif "A" <= c <= "Z":
            out.append(chr((ord(c) - 65 + shift) % 26 + 65))
        else:
            out.append(c)
    return "".join(out)


def _rail_fence_decrypt(cipher: str, rails: int) -> str:
    n = len(cipher)
    if rails < 2 or rails >= n:
        return ""
    pattern: list[int] = []
    r, step = 0, 1
    for _ in range(n):
        pattern.append(r)
        if r == 0:
            step = 1
        elif r == rails - 1:
            step = -1
        r += step
    counts = [pattern.count(i) for i in range(rails)]
    slices: list[list[str]] = []
    idx = 0
    for c in counts:
        slices.append(list(cipher[idx : idx + c]))
        idx += c
    ptrs = [0] * rails
    out = []
    for rail in pattern:
        out.append(slices[rail][ptrs[rail]])
        ptrs[rail] += 1
    return "".join(out)


def _try_single_decoders(text: str) -> list[tuple[str, str]]:
    """Return list of (method_name, decoded_text) candidates for one layer."""
    results: list[tuple[str, str]] = []
    s = text.strip()
    if not s or len(s) < 4:
        return results

    # 1. URL decode
    if "%" in s and re.search(r"%[0-9a-fA-F]{2}", s):
        dec = urllib.parse.unquote(s)
        if dec != s and is_printable_text(dec):
            results.append(("url_decode", dec))

    # 2. HTML entities
    if "&" in s and ";" in s:
        dec = html.unescape(s)
        if dec != s and is_printable_text(dec):
            results.append(("html_unescape", dec))

    # 3. Binary (8-bit groups)
    bin_tokens = s.replace(",", " ").split()
    if len(bin_tokens) >= 4 and all(re.fullmatch(r"[01]{7,8}", t) for t in bin_tokens):
        try:
            dec = "".join(chr(int(t, 2)) for t in bin_tokens)
            if is_printable_text(dec):
                results.append(("binary_ascii", dec))
        except Exception:
            pass
    elif re.fullmatch(r"[01]{32,}", s) and len(s) % 8 == 0:
        try:
            dec = "".join(chr(int(s[i : i + 8], 2)) for i in range(0, len(s), 8))
            if is_printable_text(dec):
                results.append(("binary_contiguous", dec))
        except Exception:
            pass

    # 4. Decimal ASCII
    dec_tokens = re.split(r"[\s,]+", s)
    if len(dec_tokens) >= 4 and all(t.isdigit() and 9 <= int(t) <= 126 for t in dec_tokens):
        dec = "".join(chr(int(t)) for t in dec_tokens)
        if is_printable_text(dec):
            results.append(("decimal_ascii", dec))

    # 5. Octal ASCII
    if len(dec_tokens) >= 4 and all(re.fullmatch(r"[0-7]{2,3}", t) and 9 <= int(t, 8) <= 126 for t in dec_tokens):
        dec = "".join(chr(int(t, 8)) for t in dec_tokens)
        if is_printable_text(dec) and dec != s:
            results.append(("octal_ascii", dec))

    # 6. Hex (with or without spaces/0x/\x)
    hex_clean = re.sub(r"(?:0x|\\x|[\s:-])+", "", s)
    if len(hex_clean) >= 8 and len(hex_clean) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", hex_clean):
        try:
            dec = bytes.fromhex(hex_clean).decode("utf-8", errors="strict")
            if is_printable_text(dec):
                results.append(("hex_decode", dec))
        except Exception:
            pass

    # 7. Base64 / Base64URL
    compact = re.sub(r"\s+", "", s)
    if len(compact) >= 8 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", compact):
        pad = compact + "=" * ((4 - len(compact) % 4) % 4)
        for name, fn in (("base64", base64.b64decode), ("base64url", base64.urlsafe_b64decode)):
            try:
                raw = fn(pad.encode("ascii"))
                dec = raw.decode("utf-8", errors="strict")
                if dec != s and is_printable_text(dec) and len(dec) >= 4:
                    results.append((name, dec))
                    break
            except Exception:
                pass

    # 8. Base32
    if len(compact) >= 8 and re.fullmatch(r"[A-Z2-7=]+", compact.upper()):
        pad32 = compact.upper() + "=" * ((8 - len(compact) % 8) % 8)
        try:
            dec = base64.b32decode(pad32.encode("ascii")).decode("utf-8", errors="strict")
            if dec != s and is_printable_text(dec) and len(dec) >= 4:
                results.append(("base32", dec))
        except Exception:
            pass

    # 9. Base85 / Ascii85
    if 8 <= len(compact) <= 2048:
        for name, fn in (("base85", base64.b85decode), ("ascii85", base64.a85decode)):
            try:
                dec = fn(compact.encode("ascii")).decode("utf-8", errors="strict")
                if dec != s and is_printable_text(dec) and len(dec) >= 4:
                    results.append((name, dec))
            except Exception:
                pass

    # 10. Morse code
    if re.fullmatch(r"[.\-/\s|]+", s) and ("." in s or "-" in s):
        words = re.split(r"\s*[/|]\s*|\s{3,}", s)
        decoded_words = []
        valid_syms = 0
        for w in words:
            chars = []
            for sym in w.strip().split():
                if sym in _MORSE_MAP:
                    chars.append(_MORSE_MAP[sym])
                    valid_syms += 1
            if chars:
                decoded_words.append("".join(chars))
        if valid_syms >= 4:
            results.append(("morse_code", " ".join(decoded_words)))

    # 11. Classical transforms (only keep when they produce a flag hint or unlock hex/base64 layers)
    rot13 = codecs.decode(s, "rot_13")
    if rot13 != s:
        rot_compact = re.sub(r"[\s:-]+", "", rot13)
        is_rot_hex = len(rot_compact) >= 8 and len(rot_compact) % 2 == 0 and bool(re.fullmatch(r"[0-9a-fA-F]+", rot_compact))
        if _has_flag_hint(rot13) or is_rot_hex:
            results.append(("rot13", rot13))
    atb = _atbash(s)
    if atb != s and _has_flag_hint(atb):
        results.append(("atbash", atb))
    r47 = _rot47(s)
    if r47 != s and _has_flag_hint(r47):
        results.append(("rot47", r47))
    rev = s[::-1]
    rev_c = re.sub(r"\s+", "", rev)
    is_rev_encoded = len(rev_c) >= 12 and bool(re.fullmatch(r"[A-Za-z0-9+/=_-]+", rev_c))
    if rev != s and (_has_flag_hint(rev) or is_rev_encoded):
        results.append(("reverse_string", rev))
    # Caesar 1..25 & Rail-Fence 2..7 if short enough
    if len(s) <= 512:
        for sh in range(1, 26):
            cand = _caesar(s, sh)
            if _has_flag_hint(cand):
                results.append((f"caesar_shift_{sh}", cand))
        for rails in range(2, 8):
            cand = _rail_fence_decrypt(s, rails)
            if cand and _has_flag_hint(cand):
                results.append((f"rail_fence_{rails}", cand))

    return results


def recursive_decode_text(text: str, max_depth: int = 6, max_nodes: int = 80) -> list[dict[str, Any]]:
    """
    Breadth-first multi-layer decoder returning a list of decoded candidates
    with their exact step-by-step transformation chain.
    """
    seen: set[str] = {text.strip()}
    queue: list[tuple[str, list[str]]] = [(text.strip(), [])]
    # Also seed individual tokens inside multi-line text, key=VALUE pairs, and DNS/URL labels
    for tok in re.findall(r"[A-Za-z0-9+/=_%-]{10,1024}", text)[:24]:
        for sub_tok in (tok, tok.split("=", 1)[1] if "=" in tok and not tok.endswith("=") else ""):
            st = sub_tok.strip()
            if st and len(st) >= 8 and st not in seen:
                seen.add(st)
                queue.append((st, ["extract_token"]))
    for m_kv in re.finditer(r"(?:^|[\s=:,;'\"])([A-Za-z0-9+/]{10,}={0,6})", text):
        st = m_kv.group(1).strip()
        if st and st not in seen:
            seen.add(st)
            queue.append((st, ["extract_token"]))

    findings: list[dict[str, Any]] = []
    expanded = 0
    while queue and expanded < max_nodes:
        cur, chain = queue.pop(0)
        if len(chain) >= max_depth:
            continue
        expanded += 1
        for method, dec in _try_single_decoders(cur):
            dec_s = dec.strip()
            if not dec_s or dec_s in seen:
                continue
            seen.add(dec_s)
            new_chain = chain + [method]
            findings.append({
                "chain": " -> ".join(new_chain),
                "steps": new_chain,
                "decoded": dec_s[:2048],
                "has_flag_hint": _has_flag_hint(dec_s),
            })
            queue.append((dec_s, new_chain))
    # Sort real clean flag hits (alphanumeric inside braces, fewer steps) first
    def _rank_finding(x: dict[str, Any]) -> tuple[int, int, int]:
        d = x["decoded"]
        exact_clean = int(bool(re.search(r"(?:CTF|FLAG|flag|picoCTF|HTB|THM|ACADEMY|UNI|SEC)\{[A-Za-z0-9_.\-]{3,96}\}", d)))
        return (not exact_clean, not x["has_flag_hint"], len(x["steps"]))
    findings.sort(key=_rank_finding)
    return findings


# ==============================================================================
# 2. XOR CRIB-DRAGGING & VIGENERE CRIB BREAKER
# ==============================================================================

def xor_bytes(data: bytes, key: bytes) -> bytes:
    return bytes(b ^ key[i % len(key)] for i, b in enumerate(data))


def xor_crib_solve(data: bytes, extra_cribs: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    """
    Solve single-byte XOR (keys 1..255) AND repeating-key XOR (keylen 2..16)
    using known CTF flag prefix cribs.
    """
    if not data or len(data) < 4:
        return []
    hits: list[dict[str, Any]] = []
    seen_texts: set[str] = set()
    cribs = tuple(dict.fromkeys(list(COMMON_CTF_CRIBS) + list(extra_cribs)))

    # 1. Single-byte XOR sweep
    for k in range(1, 256):
        dec = bytes(b ^ k for b in data)
        try:
            txt = dec.decode("utf-8", errors="strict")
        except Exception:
            continue
        if _has_flag_hint(txt) and is_printable_text(txt, 0.80) and txt not in seen_texts:
            seen_texts.add(txt)
            hits.append({
                "method": f"single_byte_xor(key=0x{k:02x})",
                "key_hex": f"{k:02x}",
                "key_ascii": chr(k) if 32 <= k <= 126 else "",
                "decoded": txt[:2048],
            })

    # 2. Repeating-key XOR crib-drag + memoized per-column English/CTF frequency scoring (keylen 2..16)
    # Skip repeating-key crib-dragging on plain readable ASCII/code/decoy text (>= 85% readable with words/identifiers)
    ascii_probe = "".join(chr(b) for b in data[:512] if 32 <= b <= 126 or b in (9, 10, 13))
    ascii_ratio = len(ascii_probe) / max(1, len(data[:512]))
    if ascii_ratio >= 0.85:
        low_probe = ascii_probe.lower()
        looks_like_prose_or_code = (
            (" " in ascii_probe and len(re.findall(r"[A-Za-z]{2,}", ascii_probe)) >= 3)
            or any(w in low_probe for w in ("decoy", "placeholder", "fake", "not the", "function ", "return ", "header", "corrupt", "warning"))
            or any(c in ascii_probe for c in COMMON_CTF_CRIBS)
        )
        if looks_like_prose_or_code:
            return hits
    is_ascii_input = ascii_ratio >= 0.99

    sample = data[:1024]
    _common_flag_bytes = set(b"abcdefghijklmnopqrstuvwxyz0123456789_-")
    _english_high = set(b"etaoinshrdlu_")
    _english_med = set(b"cmwfgypbv_")
    _ctf_charset = set(b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_{}-!?.:@/+ ")
    col_cache: dict[tuple[int, int], list[int]] = {}

    def _top_col_keys(klen: int, col: int, top_n: int = 8) -> list[int]:
        ck = (klen, col)
        if ck in col_cache:
            return col_cache[ck][:top_n]
        col_bytes = sample[col::klen]
        scored: list[tuple[float, int]] = []
        for cand_k in range(1, 256):
            dec_col = bytes(b ^ cand_k for b in col_bytes)
            if not all(32 <= b <= 126 for b in dec_col):
                continue
            pts = 0.0
            for b in dec_col:
                if b in _english_high:
                    pts += 3.5
                elif b in _english_med:
                    pts += 2.6
                elif b in _common_flag_bytes:
                    pts += 2.0
                elif b in _ctf_charset:
                    pts += 0.6
                else:
                    pts -= 1.2
            score = pts / max(1, len(dec_col))
            is_end_col = (col == (len(sample) - 1) % klen)
            if dec_col and dec_col[-1] == ord("}"):
                score += 1.5 if is_end_col else -3.0
            if not is_end_col and ord("}") in dec_col:
                score -= 2.0
            if 97 <= cand_k <= 122 or 48 <= cand_k <= 57:
                score += 0.4
            elif 32 <= cand_k <= 126:
                score += 0.15
            scored.append((score, cand_k))
        scored.sort(reverse=True)
        res = [k for _, k in scored[:20]]
        col_cache[ck] = res
        return res[:top_n]

    for crib in cribs:
        cb = crib.encode("ascii")
        if len(cb) > len(sample):
            continue
        for pos in range(0, min(len(sample) - len(cb) + 1, 64)):
            derived_fragment = bytes(sample[pos + i] ^ cb[i] for i in range(len(cb)))
            for klen in range(2, 17):
                if klen >= len(sample) or len(sample) < max(klen * 3, 18):
                    break
                key_arr: list[int | None] = [None] * klen
                consistent = True
                for i, kv in enumerate(derived_fragment):
                    slot = (pos + i) % klen
                    if key_arr[slot] is None:
                        key_arr[slot] = kv
                    elif key_arr[slot] != kv:
                        consistent = False
                        break
                if not consistent:
                    continue
                # Also try pinning closing '}' at the last byte of sample when compatible
                end_slot = (len(sample) - 1) % klen
                if key_arr[end_slot] is None:
                    cand_end = sample[-1] ^ ord("}")
                    col_dec = bytes(b ^ cand_end for b in sample[end_slot::klen])
                    if all(32 <= b <= 126 for b in col_dec):
                        key_arr[end_slot] = cand_end
                unknown_cols = [idx for idx, v in enumerate(key_arr) if v is None]
                if len(unknown_cols) > min(4, max(2, klen // 2)):
                    continue
                candidate_keys: list[bytes] = []
                if len(unknown_cols) == 0:
                    candidate_keys.append(bytes(v for v in key_arr if v is not None))
                elif len(unknown_cols) == 1:
                    col = unknown_cols[0]
                    for bk in _top_col_keys(klen, col, top_n=5):
                        ka = list(key_arr)
                        ka[col] = bk
                        candidate_keys.append(bytes(v for v in ka if v is not None))
                elif len(unknown_cols) == 2:
                    c0, c1 = unknown_cols[0], unknown_cols[1]
                    for bk0 in _top_col_keys(klen, c0, top_n=18):
                        for bk1 in _top_col_keys(klen, c1, top_n=18):
                            ka = list(key_arr)
                            ka[c0] = bk0
                            ka[c1] = bk1
                            candidate_keys.append(bytes(v for v in ka if v is not None))
                else:
                    col_ok = True
                    ka = list(key_arr)
                    for col in unknown_cols:
                        bks = _top_col_keys(klen, col, top_n=1)
                        if not bks:
                            col_ok = False
                            break
                        ka[col] = bks[0]
                    if col_ok and all(v is not None for v in ka):
                        candidate_keys.append(bytes(v for v in ka if v is not None))
                for key in candidate_keys:
                    if any(kb == 0 for kb in key):
                        continue
                    if is_ascii_input and not all(32 <= kb <= 126 for kb in key):
                        continue
                    dec = xor_bytes(sample, key)
                    try:
                        txt = dec.decode("utf-8", errors="strict")
                    except Exception:
                        continue
                    m_flag = re.search(re.escape(crib) + r"([^}\r\n]{3,96})\}", txt)
                    if not m_flag:
                        continue
                    inner_s = m_flag.group(1)
                    if "{" in inner_s or not all(32 <= ord(c) < 127 or c in "\r\n\t" for c in txt):
                        continue
                    clean_ratio = sum(1 for c in inner_s if c.isalnum() or c in "_-.:!@/+?") / max(1, len(inner_s))
                    if clean_ratio >= 0.90 and txt not in seen_texts:
                        seen_texts.add(txt)
                        key_ascii = key.decode("ascii", errors="replace") if all(32 <= b <= 126 for b in key) else ""
                        hits.append({
                            "method": f"repeating_key_xor(len={klen}, key={key_ascii or key.hex()})",
                            "key_hex": key.hex(),
                            "key_ascii": key_ascii,
                            "decoded": txt[:2048],
                        })
    # Rank hits that match real CTF{...} prefix cribs with clean English/lowercase character distribution first
    def _hit_rank(h: dict[str, Any]) -> tuple[int, int, int, int, int]:
        d = h["decoded"]
        starts_crib = int(any(d.startswith(c) for c in cribs))
        m_clean = re.search(r"(?:CTF|FLAG|flag|picoCTF|HTB|THM)\{([A-Za-z0-9_.\-]{3,96})\}", d)
        clean_flag = int(bool(m_clean))
        alnum_key = int(bool(h.get("key_ascii") and h["key_ascii"].isalnum()))
        etaoin = sum(1 for ch in (m_clean.group(1).lower() if m_clean else d.lower()) if ch in "etaoinshrdlu_0123456789")
        clean = sum(1 for ch in d if ch.isalnum() or ch in "_{}-")
        return (clean_flag, starts_crib, alnum_key, etaoin, clean)
    hits.sort(key=_hit_rank, reverse=True)
    return hits


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    clean_k = [ord(c.lower()) - 97 for c in key if c.isalpha()]
    if not clean_k:
        return ciphertext
    out = []
    ki = 0
    for ch in ciphertext:
        if "a" <= ch <= "z":
            shift = clean_k[ki % len(clean_k)]
            out.append(chr((ord(ch) - 97 - shift) % 26 + 97))
            ki += 1
        elif "A" <= ch <= "Z":
            shift = clean_k[ki % len(clean_k)]
            out.append(chr((ord(ch) - 65 - shift) % 26 + 65))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def vigenere_crib_solve(ciphertext: str, extra_cribs: tuple[str, ...] = ()) -> list[dict[str, Any]]:
    """Recover alphabetic Vigenere keys using known CTF prefix cribs + column ETAOIN scoring."""
    hits: list[dict[str, Any]] = []
    seen: set[str] = set()
    # Skip if input already contains explicit decoy/example context or clean plaintext flag format
    if re.search(r"(?:decoy|red\s*herring|fake\s*flag|not\s+the\s+(?:real\s+)?flag|example\s+format|placeholder)", ciphertext, re.I):
        return hits
    cribs = [c.rstrip("{") for c in (*COMMON_CTF_CRIBS, *extra_cribs) if len(c.rstrip("{")) >= 3]
    letters_only = [c for c in ciphertext if c.isascii() and c.isalpha()]
    if len(letters_only) < 6:
        return hits

    # Do not run Vigenere shifts if text already starts cleanly with a plaintext prefix crib
    if any(re.search(rf"\b{re.escape(c)}\{{", ciphertext) for c in cribs):
        return hits

    _etaoin_set = set("etaoinshrdlu")

    for crib in cribs:
        m = re.search(r"([A-Za-z]{" + str(len(crib)) + r"})\{", ciphertext)
        if not m:
            continue
        ct_prefix = m.group(1)
        alpha_offset = sum(1 for c in ciphertext[: m.start()] if c.isalpha())
        shifts = [(ord(ct_prefix[i].lower()) - ord(crib[i].lower())) % 26 for i in range(len(crib))]
        for klen in range(2, min(10, len(letters_only) // 2) + 1):
            key_arr: list[int | None] = [None] * klen
            ok = True
            for i, sh in enumerate(shifts):
                slot = (alpha_offset + i) % klen
                if key_arr[slot] is None:
                    key_arr[slot] = sh
                elif key_arr[slot] != sh:
                    ok = False
                    break
            if not ok:
                continue
            unknown_cols = [idx for idx, v in enumerate(key_arr) if v is None]
            if len(unknown_cols) > max(0, klen - len(shifts)):
                continue
            if not unknown_cols:
                cand_key_arrs = [[int(v) for v in key_arr if v is not None]]
            elif len(unknown_cols) <= 5 and len(letters_only) >= klen + 2:
                # Score each unknown alpha column by ETAOIN letter frequency
                cand_lists: list[list[int]] = []
                for col in unknown_cols:
                    col_chars = [c.lower() for idx_c, c in enumerate(letters_only) if idx_c % klen == col]
                    scored_sh = []
                    for sh in range(26):
                        dec_col = [chr((ord(c) - 97 - sh) % 26 + 97) for c in col_chars]
                        sc = sum(1 for dc in dec_col if dc in _etaoin_set)
                        scored_sh.append((sc, sh))
                    scored_sh.sort(reverse=True)
                    top_k = 3 if len(unknown_cols) <= 2 else (2 if len(unknown_cols) <= 3 else 1)
                    cand_lists.append([s for _, s in scored_sh[:top_k]])
                import itertools
                cand_key_arrs = []
                for combo in itertools.islice(itertools.product(*cand_lists), 16):
                    ka = list(key_arr)
                    for col, shv in zip(unknown_cols, combo):
                        ka[col] = shv
                    cand_key_arrs.append([int(v) for v in ka if v is not None])
            else:
                continue

            for ka in cand_key_arrs:
                key_str = "".join(chr(97 + v) for v in ka)
                dec = vigenere_decrypt(ciphertext, key_str)
                if _has_flag_hint(dec) and dec not in seen:
                    seen.add(dec)
                    hits.append({
                        "method": f"vigenere_crib(key='{key_str}')",
                        "key": key_str,
                        "decoded": dec[:2048],
                    })
    # Also test common educational Vigenere keywords if cribs only recovered partial length
    for wkey in ("strix", "cyberlab", "cyber", "secret", "crypto", "portal", "agent", "vigenere", "cipher", "academy", "security"):
        dec = vigenere_decrypt(ciphertext, wkey)
        if any(re.search(rf"{re.escape(c)}\{{[A-Za-z0-9_.\-]{{3,64}}\}}", dec) for c in cribs) and dec not in seen:
            seen.add(dec)
            hits.append({"method": f"vigenere_dict(key='{wkey}')", "key": wkey, "decoded": dec[:2048]})
    hits.sort(
        key=lambda h: (
            int(str(h.get("method", "")).startswith("vigenere_dict")),
            int(any(h["decoded"].startswith(f"{c}{{") for c in cribs)),
            sum(1 for ch in h["decoded"].lower() if ch in _etaoin_set),
        ),
        reverse=True,
    )
    return hits


# ==============================================================================
# 3. EDUCATIONAL RSA WEAK-PARAMETER SOLVER (PURE PYTHON)
# ==============================================================================

def _iroot(k: int, n: int) -> tuple[int, bool]:
    """Exact integer k-th root via Newton's method."""
    if n < 0:
        return 0, False
    if n < 2:
        return n, True
    if k == 1:
        return n, True
    hi = 1
    while hi ** k <= n:
        hi *= 2
    lo = hi // 2
    while lo < hi:
        mid = (lo + hi) // 2
        if mid ** k < n:
            lo = mid + 1
        else:
            hi = mid
    return lo, (lo ** k == n)


def _int_to_text(m: int) -> str:
    if m <= 0:
        return ""
    length = (m.bit_length() + 7) // 8
    raw = m.to_bytes(length, "big")
    try:
        txt = raw.decode("utf-8", errors="strict")
        return txt if is_printable_text(txt, 0.85) else raw.decode("latin-1", errors="replace")
    except Exception:
        return raw.decode("utf-8", errors="ignore")


def _fermat_factor(n: int, max_steps: int = 100000) -> tuple[int, int] | None:
    if n % 2 == 0:
        return 2, n // 2
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            p, q = a - b, a + b
            if p > 1 and q > 1:
                return p, q
        a += 1
    return None


def _pollard_rho(n: int, max_iters: int = 50000) -> int | None:
    if n % 2 == 0:
        return 2
    for c in (1, 2, 3, 5, 7):
        x, y, d = 2, 2, 1
        for _ in range(max_iters):
            x = (x * x + c) % n
            y = (y * y + c) % n
            y = (y * y + c) % n
            d = math.gcd(abs(x - y), n)
            if d == n:
                break
            if d > 1:
                return d
    return None


def _wiener_attack(e: int, n: int) -> int | None:
    """Continued-fraction Wiener attack for small private exponent d."""
    # Continued fraction expansion of e/n
    cf: list[int] = []
    num, den = e, n
    while den:
        q = num // den
        cf.append(q)
        num, den = den, num - q * den
        if len(cf) > 4000:
            break
    # Convergents k/d
    p0, p1 = 0, 1
    q0, q1 = 1, 0
    for a in cf:
        k = a * p1 + p0
        d = a * q1 + q0
        p0, p1 = p1, k
        q0, q1 = q1, d
        if k == 0 or d == 0 or (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        b = n - phi + 1
        disc = b * b - 4 * n
        if disc >= 0:
            s = math.isqrt(disc)
            if s * s == disc and (b + s) % 2 == 0:
                p = (b + s) // 2
                q = (b - s) // 2
                if p > 1 and q > 1 and p * q == n:
                    return d
    return None


def _egcd(a: int, b: int) -> tuple[int, int, int]:
    if a == 0:
        return b, 0, 1
    g, y, x = _egcd(b % a, a)
    return g, x - (b // a) * y, y


def solve_weak_rsa(
    *,
    n: int | None = None,
    e: int | None = None,
    c: int | None = None,
    p: int | None = None,
    q: int | None = None,
    e2: int | None = None,
    c2: int | None = None,
) -> dict[str, Any]:
    """
    Attempt educational weak-RSA attacks:
      1. Known p, q
      2. Common modulus (n, e1, e2, c1, c2)
      3. Small public exponent k-th root (m^e < n)
      4. Wiener's small-d attack
      5. Fermat factorization (close primes)
      6. Trial division + Pollard's rho (small/medium n)
    """
    # 1. Direct p, q
    if p and q and e and c:
        n_calc = n or (p * q)
        phi = (p - 1) * (q - 1)
        if math.gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            m = pow(c, d, n_calc)
            return {"solved": True, "attack": "known_p_q", "p": p, "q": q, "d": d, "m": m, "plaintext": _int_to_text(m)}

    # 2. Common modulus
    if n and e and c and e2 and c2:
        g, s1, s2 = _egcd(e, e2)
        if g == 1:
            part1 = pow(c, s1, n) if s1 >= 0 else pow(pow(c, -1, n), -s1, n)
            part2 = pow(c2, s2, n) if s2 >= 0 else pow(pow(c2, -1, n), -s2, n)
            m = (part1 * part2) % n
            return {"solved": True, "attack": "common_modulus", "m": m, "plaintext": _int_to_text(m)}

    # 3. Small e exact root
    if e and c and 2 <= e <= 17:
        root, exact = _iroot(e, c)
        if exact:
            return {"solved": True, "attack": f"small_e_root(e={e})", "m": root, "plaintext": _int_to_text(root)}

    if not (n and e and c):
        return {"solved": False, "error": "Need at least n, e, c (or p, q, e, c)."}

    # 4. Wiener's attack
    d_w = _wiener_attack(e, n)
    if d_w:
        m = pow(c, d_w, n)
        return {"solved": True, "attack": "wiener_small_d", "d": d_w, "m": m, "plaintext": _int_to_text(m)}

    # 5. Fermat factorization (close primes)
    ferm = _fermat_factor(n)
    if ferm:
        fp, fq = ferm
        phi = (fp - 1) * (fq - 1)
        if math.gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            m = pow(c, d, n)
            return {"solved": True, "attack": "fermat_close_primes", "p": fp, "q": fq, "d": d, "m": m, "plaintext": _int_to_text(m)}

    # 6. Small trial division + Pollard's rho
    factor = None
    for cand in range(2, min(100000, math.isqrt(n) + 1)):
        if n % cand == 0:
            factor = cand
            break
    if factor is None and n.bit_length() <= 128:
        factor = _pollard_rho(n)
    if factor and factor > 1 and n % factor == 0:
        fp, fq = factor, n // factor
        phi = (fp - 1) * (fq - 1)
        if math.gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            m = pow(c, d, n)
            return {"solved": True, "attack": "factorization_pollard_rho", "p": fp, "q": fq, "d": d, "m": m, "plaintext": _int_to_text(m)}

    return {"solved": False, "error": "Modulus did not yield to small-e, Wiener, Fermat, or bounded Pollard rho."}


def extract_pem_rsa_pubkey(text: str) -> dict[str, int]:
    """Pure-Python ASN.1 DER SubjectPublicKeyInfo / PKCS#1 RSA (n, e) extractor."""
    m = re.search(r"-----BEGIN (?:RSA )?PUBLIC KEY-----(.*?)-----END (?:RSA )?PUBLIC KEY-----", text, re.S)
    if not m:
        return {}
    try:
        der = base64.b64decode(re.sub(r"\s+", "", m.group(1)))
    except Exception:
        return {}

    def _read_len(buf: bytes, idx: int) -> tuple[int, int]:
        b = buf[idx]
        idx += 1
        if b < 0x80:
            return b, idx
        cnt = b & 0x7F
        return int.from_bytes(buf[idx : idx + cnt], "big"), idx + cnt

    def _extract_ints(buf: bytes) -> list[int]:
        ints: list[int] = []
        i = 0
        while i < len(buf) - 2:
            tag = buf[i]
            ln, nxt = _read_len(buf, i + 1)
            if nxt + ln > len(buf):
                break
            if tag == 0x02:  # INTEGER
                ints.append(int.from_bytes(buf[nxt : nxt + ln], "big"))
                i = nxt + ln
            elif tag == 0x30:  # SEQUENCE
                ints.extend(_extract_ints(buf[nxt : nxt + ln]))
                i = nxt + ln
            elif tag == 0x03 and ln > 1:  # BIT STRING (skip unused-bits byte)
                ints.extend(_extract_ints(buf[nxt + 1 : nxt + ln]))
                i = nxt + ln
            else:
                i = nxt + ln
        return ints

    big_ints = [x for x in _extract_ints(der) if x > 1]
    if len(big_ints) >= 2:
        n_cand = max(big_ints)
        e_cands = [x for x in big_ints if x != n_cand and 3 <= x <= 1048576]
        if n_cand.bit_length() >= 16 and e_cands:
            return {"n": n_cand, "e": e_cands[-1]}
    return {}


def parse_rsa_params_from_text(text: str) -> dict[str, Any]:
    params: dict[str, Any] = {}
    if "PUBLIC KEY" in text:
        params.update(extract_pem_rsa_pubkey(text))
    for key in ("n", "e", "c", "p", "q", "d", "dp", "dq", "e1", "e2", "c1", "c2", "c3", "n1", "n2", "n3"):
        m = re.search(rf"(?<![A-Za-z0-9_]){key}\s*[:=]\s*(0x[0-9a-fA-F]+|\d+)", text, re.I)
        if m:
            raw = m.group(1)
            params[key.lower()] = int(raw, 16) if raw.lower().startswith("0x") else int(raw)
    if "e1" in params and "e" not in params:
        params["e"] = params["e1"]
    if "c1" in params and "c" not in params:
        params["c"] = params["c1"]
    if "n1" in params and "n" not in params:
        params["n"] = params["n1"]
    return params


# ==============================================================================
# 4. ADVANCED STEGANOGRAPHY (ZERO-WIDTH, WHITESPACE, PNG CHUNKS, MULTI-LSB, WAV)
# ==============================================================================

def decode_zero_width_stego(text: str) -> list[dict[str, str]]:
    """Decode Zero-Width Unicode steganography (U+200B, U+200C, U+200D, U+FEFF)."""
    zw_chars = [c for c in text if c in "\u200b\u200c\u200d\ufeff"]
    if len(zw_chars) < 8:
        return []
    hits: list[dict[str, str]] = []
    uniq = sorted(set(zw_chars))
    if len(uniq) >= 2:
        # Try common 2-symbol binary mappings
        pairs = [
            ("\u200b", "\u200c"),
            ("\u200c", "\u200b"),
            ("\u200b", "\u200d"),
            ("\u200d", "\u200b"),
            (uniq[0], uniq[1]),
            (uniq[1], uniq[0]),
        ]
        seen_out: set[str] = set()
        for zero_c, one_c in pairs:
            bits = "".join("0" if c == zero_c else ("1" if c == one_c else "") for c in zw_chars)
            if len(bits) < 8:
                continue
            chars = []
            for i in range(0, len(bits) - 7, 8):
                b = int(bits[i : i + 8], 2)
                if b == 0:
                    break
                if 9 <= b <= 126:
                    chars.append(chr(b))
            out = "".join(chars).strip()
            if len(out) >= 4 and is_printable_text(out) and out not in seen_out:
                seen_out.add(out)
                hits.append({"method": f"zero_width_binary(0=U+{ord(zero_c):04X},1=U+{ord(one_c):04X})", "decoded": out})
    return hits


def decode_whitespace_stego(text: str) -> list[dict[str, str]]:
    """Decode trailing space/tab whitespace steganography across lines."""
    trailing = []
    for line in text.splitlines():
        m = re.search(r"([ \t]+)$", line)
        if m:
            trailing.append(m.group(1))
    joined = "".join(trailing)
    if len(joined) < 8 or not (" " in joined and "\t" in joined):
        return []
    hits: list[dict[str, str]] = []
    for zero_c, one_c, label in ((" ", "\t", "space=0,tab=1"), ("\t", " ", "tab=0,space=1")):
        bits = "".join("0" if c == zero_c else "1" for c in joined)
        chars = [chr(int(bits[i : i + 8], 2)) for i in range(0, len(bits) - 7, 8)]
        out = "".join(chars).rstrip("\x00")
        if len(out) >= 4 and is_printable_text(out):
            hits.append({"method": f"whitespace_stego({label})", "decoded": out})
    return hits


def parse_png_chunks(raw: bytes) -> list[dict[str, Any]]:
    """Pure-Python PNG chunk parser extracting tEXt, zTXt (zlib), iTXt, and trailing EOF data."""
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return []
    chunks: list[dict[str, Any]] = []
    pos = 8
    while pos + 8 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8].decode("latin-1", errors="replace")
        data_start = pos + 8
        data_end = data_start + length
        if data_end + 4 > len(raw):
            break
        cdata = raw[data_start:data_end]
        pos = data_end + 4
        if ctype == "tEXt":
            txt = cdata.replace(b"\x00", b": ").decode("utf-8", errors="ignore")
            chunks.append({"type": "tEXt", "text": txt})
        elif ctype == "zTXt":
            nul = cdata.find(b"\x00")
            if nul != -1 and nul + 2 <= len(cdata):
                key = cdata[:nul].decode("latin-1", errors="replace")
                try:
                    val = zlib.decompress(cdata[nul + 2 :]).decode("utf-8", errors="ignore")
                    chunks.append({"type": "zTXt", "text": f"{key}: {val}"})
                except Exception:
                    pass
        elif ctype == "iTXt":
            txt = cdata.replace(b"\x00", b" ").decode("utf-8", errors="ignore")
            chunks.append({"type": "iTXt", "text": txt})
        elif ctype not in ("IHDR", "IDAT", "IEND", "PLTE", "tRNS", "gAMA", "cHRM", "sRGB", "pHYs", "sBIT"):
            dec = cdata.decode("utf-8", errors="ignore")
            if len(dec.strip()) >= 4:
                chunks.append({"type": ctype, "text": dec[:1024]})
        if ctype == "IEND":
            if pos < len(raw):
                tail = raw[pos:]
                chunks.append({
                    "type": "EOF_TRAILER",
                    "bytes": len(tail),
                    "text": tail.decode("utf-8", errors="ignore")[:2048],
                })
            break
    return chunks


def extract_image_multichannel_lsb(path: Path, max_bytes: int = 2048) -> list[dict[str, str]]:
    """Extract LSB bitstreams across R, G, B, RGB, and BGR channels via Pillow."""
    try:
        from PIL import Image
    except Exception:
        return []
    hits: list[dict[str, str]] = []
    try:
        img = Image.open(path)
        rgb = img.convert("RGB")
        _px_iter = rgb.get_flattened_data() if hasattr(rgb, "get_flattened_data") else rgb.getdata()
        pixels = list(_px_iter)[: max_bytes * 8]
    except Exception:
        return []

    channel_modes = [
        ("RGB", [c for px in pixels for c in px]),
        ("R", [px[0] for px in pixels]),
        ("G", [px[1] for px in pixels]),
        ("B", [px[2] for px in pixels]),
        ("BGR", [c for px in pixels for c in (px[2], px[1], px[0])]),
    ]
    seen: set[str] = set()
    for mode_name, vals in channel_modes:
        bits = [v & 1 for v in vals[: max_bytes * 8]]
        out_bytes = bytearray()
        for i in range(0, len(bits) - 7, 8):
            byte_val = 0
            for b in bits[i : i + 8]:
                byte_val = (byte_val << 1) | b
            if byte_val == 0 and len(out_bytes) >= 4:
                break
            out_bytes.append(byte_val)
        txt = out_bytes.decode("utf-8", errors="ignore")
        m = re.search(r"[A-Za-z0-9_]{2,16}\{[^}\r\n]{3,128}\}", txt)
        if m:
            found = m.group(0)
            if found not in seen:
                seen.add(found)
                hits.append({"channel": mode_name, "decoded": txt[:512], "flag_match": found})
        elif len(txt.strip()) >= 8 and is_printable_text(txt[:64], 0.92):
            snippet = txt[:256].strip()
            if snippet not in seen:
                seen.add(snippet)
                hits.append({"channel": mode_name, "decoded": snippet, "flag_match": ""})
    return hits


def extract_wav_lsb(path: Path, max_bytes: int = 1024) -> list[dict[str, str]]:
    """Pure-Python WAV PCM LSB bitstream extractor."""
    hits: list[dict[str, str]] = []
    try:
        with wave.open(str(path), "rb") as wf:
            frames = wf.readframes(min(wf.getnframes(), max_bytes * 16))
        if not frames:
            return []
        bits = [b & 1 for b in frames[: max_bytes * 8]]
        out = bytearray()
        for i in range(0, len(bits) - 7, 8):
            val = 0
            for bit in bits[i : i + 8]:
                val = (val << 1) | bit
            if val == 0 and len(out) >= 4:
                break
            out.append(val)
        txt = out.decode("utf-8", errors="ignore")
        if _has_flag_hint(txt) or (len(txt.strip()) >= 8 and is_printable_text(txt[:64], 0.90)):
            hits.append({"channel": "WAV_LSB", "decoded": txt[:512]})
    except Exception:
        pass
    return hits


# ==============================================================================
# 5. DEEP FORENSICS & PURE-PYTHON PCAP/PCAPNG PARSER
# ==============================================================================

def detect_magic_type(raw: bytes, ext: str = "") -> dict[str, Any]:
    detected_ext = "unknown"
    desc = "Unknown binary/text"
    for sig, tag, label in _MAGIC_SIGS:
        if raw.startswith(sig):
            detected_ext = tag
            desc = label
            break
    if detected_ext == "unknown" and is_printable_text(raw[:512].decode("utf-8", errors="ignore"), 0.85):
        detected_ext = "text"
        desc = "Plain text"
    clean_ext = ext.lower().lstrip(".")
    mismatch = bool(
        clean_ext
        and detected_ext not in ("unknown", "text")
        and clean_ext != detected_ext
        and not (detected_ext == "zip" and clean_ext in ("docx", "xlsx", "pptx", "jar", "apk", "odt"))
        and not (detected_ext == "jpg" and clean_ext == "jpeg")
    )
    return {
        "detected_type": detected_ext,
        "description": desc,
        "declared_ext": clean_ext,
        "extension_mismatch": mismatch,
    }


def parse_pcap_pure_python(path: Path) -> dict[str, Any]:
    """
    Pure-Python PCAP / PCAPNG packet payload & printable-stream extractor.
    Works on any student machine even when tshark/wireshark is not installed!
    """
    raw = path.read_bytes()
    if len(raw) < 24:
        return {"ok": False, "reason": "file_too_small", "packets": 0, "extracted_strings": []}
    magic = raw[:4]
    payload_chunks: list[bytes] = []
    pkt_count = 0

    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        endian = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"
        pos = 24
        while pos + 16 <= len(raw) and pkt_count < 5000:
            _, _, incl_len, _ = struct.unpack(endian + "IIII", raw[pos : pos + 16])
            pos += 16
            if incl_len > len(raw) - pos or incl_len > 65536:
                break
            payload_chunks.append(raw[pos : pos + incl_len])
            pos += incl_len
            pkt_count += 1
    elif magic == b"\x0a\x0d\x0d\x0a":
        # PCAPNG blocks: Enhanced Packet Block = 0x00000006
        pos = 0
        while pos + 12 <= len(raw) and pkt_count < 5000:
            btype, blen = struct.unpack("<II", raw[pos : pos + 8])
            if blen < 12 or pos + blen > len(raw):
                break
            if btype == 6 and blen >= 32:
                cap_len = struct.unpack("<I", raw[pos + 20 : pos + 24])[0]
                if 28 + cap_len <= blen:
                    payload_chunks.append(raw[pos + 28 : pos + 28 + cap_len])
                    pkt_count += 1
            pos += blen
    else:
        return {"ok": False, "reason": "not_pcap_or_pcapng", "packets": 0, "extracted_strings": []}

    joined = b"\n".join(payload_chunks)
    strings = [m.decode("ascii", errors="ignore") for m in re.findall(rb"[\x20-\x7e]{5,}", joined)]
    # Reconstruct HTTP / DNS / Flag lines
    interesting = [
        s for s in strings
        if _has_flag_hint(s) or any(k in s.lower() for k in ("http/", "get ", "post ", "cookie:", "authorization:", "flag", "secret", "pass", "user"))
    ]
    return {
        "ok": True,
        "format": "pcapng" if magic == b"\x0a\x0d\x0d\x0a" else "pcap",
        "packets": pkt_count,
        "extracted_strings": (interesting + strings[:80])[:120],
        "joined_text": "\n".join((interesting + strings[:60])[:100])[:16000],
    }


def extract_forensics_deep(path: Path) -> dict[str, Any]:
    """Deep pure-Python forensic extraction for ZIP/GZIP/TAR/PDF/SQLite/PCAP/Git/PNG."""
    out: dict[str, Any] = {"file": str(path), "findings": [], "blobs": []}
    if path.is_dir():
        # Check for .git forensics
        git_dir = path / ".git" if (path / ".git").is_dir() else (path if path.name == ".git" else None)
        if git_dir and git_dir.is_dir():
            try:
                proc = subprocess.run(
                    ["git", "-C", str(git_dir.parent), "log", "--all", "-p", "-n", "20"],
                    capture_output=True, text=True, timeout=8,
                )
                if proc.stdout:
                    out["findings"].append("git_history_extracted")
                    out["blobs"].append(("git_log_all", proc.stdout[:16000]))
            except Exception:
                pass
        return out

    if not path.is_file():
        return out
    raw = path.read_bytes()
    magic_info = detect_magic_type(raw, path.suffix)
    out["magic"] = magic_info

    # 1. Nested embedded or native ZIP / GZIP / DOCX / XLSX (depth=2)
    def _extract_zip_buf(raw_z: bytes, prefix_lbl: str, depth: int = 0) -> None:
        if depth > 2:
            return
        try:
            with zipfile.ZipFile(io.BytesIO(raw_z)) as zf:
                names = zf.namelist()[:40]
                out["findings"].append(f"{prefix_lbl}:{len(names)}_entries")
                for nm in names[:20]:
                    info = zf.getinfo(nm)
                    if info.file_size > 262144 or info.is_dir():
                        continue
                    try:
                        data = zf.read(nm)
                        if data.startswith(b"\x1f\x8b\x08"):
                            try:
                                gtxt = gzip.decompress(data).decode("utf-8", errors="ignore")
                                out["blobs"].append((f"{prefix_lbl}:{nm}:gzip", gtxt[:8000]))
                                out["findings"].append(f"nested_gzip:{nm}")
                            except Exception:
                                pass
                        elif data.startswith(b"PK\x03\x04"):
                            _extract_zip_buf(data, f"{prefix_lbl}:{nm}", depth + 1)
                        try:
                            txt = data.decode("utf-8")
                        except UnicodeDecodeError:
                            txt = data.decode("latin-1", errors="ignore")
                        if txt.strip():
                            out["blobs"].append((f"{prefix_lbl}:{nm}", txt[:8000]))
                    except Exception:
                        pass
        except Exception:
            pass

    zip_offsets = [m.start() for m in re.finditer(b"PK\x03\x04", raw)][:3]
    for off in zip_offsets:
        _extract_zip_buf(raw[off:], f"zip[{off}]", 0)

    # 2. GZIP
    if raw.startswith(b"\x1f\x8b\x08"):
        try:
            dec = gzip.decompress(raw).decode("utf-8", errors="ignore")
            out["findings"].append("gzip_decompressed")
            out["blobs"].append(("gzip_content", dec[:12000]))
        except Exception:
            pass

    # 3. TAR
    if tarfile.is_tarfile(str(path)):
        try:
            with tarfile.open(str(path), "r:*") as tf:
                for member in tf.getmembers()[:20]:
                    if member.isfile() and member.size <= 262144:
                        fh = tf.extractfile(member)
                        if fh:
                            txt = fh.read().decode("utf-8", errors="ignore")
                            if txt.strip():
                                out["blobs"].append((f"tar:{member.name}", txt[:8000]))
        except Exception:
            pass

    # 4. PDF FlateDecode streams & metadata
    if raw.startswith(b"%PDF-"):
        out["findings"].append("pdf_detected")
        for idx, m in enumerate(re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.S)):
            if idx >= 30:
                break
            chunk = m.group(1)
            for payload in (chunk,):
                try:
                    dec = zlib.decompress(payload).decode("utf-8", errors="ignore")
                    if dec.strip():
                        out["blobs"].append((f"pdf_stream_{idx}", dec[:4000]))
                except Exception:
                    txt = payload.decode("utf-8", errors="ignore")
                    if _has_flag_hint(txt):
                        out["blobs"].append((f"pdf_raw_stream_{idx}", txt[:4000]))

    # 5. SQLite 3 database
    if raw.startswith(b"SQLite format 3\x00"):
        out["findings"].append("sqlite_detected")
        try:
            conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
            cur = conn.cursor()
            tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            dump_lines = [f"tables: {', '.join(tables)}"]
            for t in tables[:15]:
                try:
                    rows = cur.execute(f'SELECT * FROM "{t}" LIMIT 50').fetchall()
                    for r in rows:
                        dump_lines.append(f"{t}: {r}")
                except Exception:
                    pass
            conn.close()
            out["blobs"].append(("sqlite_dump", "\n".join(dump_lines)[:12000]))
        except Exception:
            pass

    # 6. PCAP / PCAPNG
    if magic_info["detected_type"] in ("pcap", "pcapng"):
        pcap_res = parse_pcap_pure_python(path)
        if pcap_res.get("ok"):
            out["findings"].append(f"{pcap_res['format']}:{pcap_res['packets']}_packets")
            out["blobs"].append(("pcap_pure_python", pcap_res["joined_text"]))

    return out


# ==============================================================================
# 6. WEB CTF PRO (JWT DECODER, HTML/JS SECRET HARVESTER, COOKIE DECODER)
# ==============================================================================

def decode_jwt_token(token: str) -> dict[str, Any] | None:
    parts = token.strip().split(".")
    if len(parts) != 3:
        return None
    try:
        def _b64u(s: str) -> bytes:
            return base64.urlsafe_b64decode(s + "=" * ((4 - len(s) % 4) % 4))
        hdr = json.loads(_b64u(parts[0]).decode("utf-8"))
        pay = json.loads(_b64u(parts[1]).decode("utf-8"))
        warnings: list[str] = []
        alg = str(hdr.get("alg", "")).lower()
        if alg == "none":
            warnings.append("alg=none unsigned token")
        elif alg.startswith("hs"):
            warnings.append(f"symmetric HMAC ({hdr.get('alg')}) — check weak secret / key confusion")
        if "kid" in hdr:
            warnings.append("kid header present — inspect for path traversal / SQLi")
        if "jku" in hdr or "x5u" in hdr:
            warnings.append("jku/x5u header present — check SSRF / key injection")
        return {"header": hdr, "payload": pay, "warnings": warnings, "raw_decoded": json.dumps({"header": hdr, "payload": pay})}
    except Exception:
        return None


def harvest_web_artifacts(text: str) -> dict[str, Any]:
    """Extract HTML comments, JS endpoints, JWT tokens, base64 strings, and hints from web text."""
    comments = re.findall(r"<!--(.*?)-->", text, re.S)[:30]
    js_comments = re.findall(r"(?://[^\n]{3,200}|/\*.*?\*/)", text, re.S)[:30]
    jwts_raw = list(dict.fromkeys(re.findall(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", text)))[:10]
    jwts = [d for tok in jwts_raw if (d := decode_jwt_token(tok)) is not None]
    endpoints = list(dict.fromkeys(re.findall(r"""["'](/[a-zA-Z0-9_./-]{2,80})["']""", text)))[:40]
    return {
        "html_comments": [c.strip()[:300] for c in comments if c.strip()],
        "js_comments": [c.strip()[:300] for c in js_comments if c.strip()],
        "jwts": jwts,
        "endpoints": endpoints,
    }


# ==============================================================================
# 7. BINARY / PWN STATIC TRIAGE + DE BRUIJN CYCLIC GENERATOR/FINDER
# ==============================================================================

def cyclic_create(length: int, n: int = 4) -> bytes:
    """Generate a De Bruijn cyclic pattern (compatible with pwntools cyclic) for authorized local pwn practice."""
    if length <= 0:
        return b""
    alphabet = b"abcdefghijklmnopqrstuvwxyz"
    k = len(alphabet)
    a = [0] * (k * n)
    seq: list[int] = []

    def db(t: int, p: int) -> None:
        if len(seq) >= length:
            return
        if t > n:
            if n % p == 0:
                seq.extend(a[1 : p + 1])
        else:
            a[t] = a[t - p]
            db(t + 1, p)
            for j in range(a[t - p] + 1, k):
                if len(seq) >= length:
                    return
                a[t] = j
                db(t + 1, t)

    db(1, 1)
    return bytes(alphabet[i] for i in seq[:length])


def cyclic_find(subseq: str | bytes, max_len: int = 20000) -> dict[str, Any]:
    """Find offset of a 4-byte ASCII or hex (0x6161616b) value in the cyclic pattern."""
    pat = cyclic_create(max_len, n=4)
    candidates: list[tuple[str, bytes]] = []
    if isinstance(subseq, bytes):
        candidates.append(("raw", subseq))
    else:
        s = subseq.strip()
        if s.lower().startswith("0x"):
            val = int(s, 16)
            byte_len = max(4, (val.bit_length() + 7) // 8)
            candidates.append(("little_endian", val.to_bytes(byte_len, "little")[:4]))
            candidates.append(("big_endian", val.to_bytes(byte_len, "big")[-4:]))
        else:
            candidates.append(("ascii", s.encode("ascii", errors="ignore")))
    for mode, needle in candidates:
        if len(needle) >= 3:
            idx = pat.find(needle)
            if idx != -1:
                return {"found": True, "offset": idx, "endian_mode": mode, "pattern_bytes": needle.decode("latin-1")}
    return {"found": False, "offset": -1}


def analyze_elf_security(path: Path) -> dict[str, Any]:
    """Safe static ELF header, mitigation (NX/PIE/Canary/RELRO), and interesting-symbol profiler."""
    raw = path.read_bytes()
    if not raw.startswith(b"\x7fELF") or len(raw) < 64:
        return {"is_elf": False}
    bits = 64 if raw[4] == 2 else 32
    endian = "little" if raw[5] == 1 else "big"
    e_type = struct.unpack("<H" if endian == "little" else ">H", raw[16:18])[0]
    pie = e_type == 3  # ET_DYN
    canary = b"__stack_chk_fail" in raw
    dangerous_funcs = [fn for fn in ("gets", "strcpy", "strcat", "sprintf", "vsprintf", "scanf", "system", "execve", "popen") if fn.encode() in raw]
    win_hints: list[str] = []
    nx = "unknown"
    relro = "none"

    # Enrich via readelf/nm if installed (safe static inspection only)
    for cmd, kind in ((["readelf", "-lW", str(path)], "phdr"), (["nm", "-C", str(path)], "nm")):
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=6)
            if proc.returncode == 0:
                out = proc.stdout
                if kind == "phdr":
                    if "GNU_STACK" in out:
                        nx = "enabled" if "RWE" not in out.split("GNU_STACK", 1)[1].splitlines()[0] else "disabled (RWX stack!)"
                    if "GNU_RELRO" in out:
                        relro = "full" if (b"BIND_NOW" in raw or "BIND_NOW" in out) else "partial"
                elif kind == "nm":
                    for line in out.splitlines():
                        low = line.lower()
                        if any(k in low for k in ("win", "flag", "shell", "backdoor", "secret", "get_flag", "print_flag")):
                            win_hints.append(line.strip()[:120])
        except Exception:
            pass

    return {
        "is_elf": True,
        "bits": bits,
        "endian": endian,
        "mitigations": {
            "PIE": pie,
            "NX": nx,
            "Canary": canary,
            "RELRO": relro,
        },
        "dangerous_imports": dangerous_funcs,
        "interesting_symbols": win_hints[:20],
    }


# ==============================================================================
# 8. REVERSE ENGINEERING STATIC SCRIPT & BYTECODE DEOBFUSCATOR
# ==============================================================================

def deobfuscate_re_script(path: Path) -> dict[str, Any]:
    """Safely disassemble Python .pyc or deobfuscate JS/Python/C flag arrays (zero execution)."""
    out: dict[str, Any] = {"findings": [], "blobs": []}
    if not path.is_file():
        return out
    raw = path.read_bytes()

    # 1. Python .pyc static bytecode disassembly (never executes!)
    if path.suffix.lower() == ".pyc" and len(raw) > 16:
        for hdr_size in (16, 12, 8):
            try:
                code_obj = marshal.loads(raw[hdr_size:])
                buf = io.StringIO()
                dis.dis(code_obj, file=buf)
                consts = repr(getattr(code_obj, "co_consts", ()))
                out["findings"].append(f"pyc_disassembled(hdr={hdr_size})")
                out["blobs"].append(("pyc_consts", consts[:8000]))
                out["blobs"].append(("pyc_disasm", buf.getvalue()[:8000]))
                break
            except Exception:
                continue

    txt = raw.decode("utf-8", errors="ignore")
    if not txt:
        return out

    # 2. JS String.fromCharCode(67, 84, 70, ...)
    for idx, m in enumerate(re.finditer(r"String\.fromCharCode\(([0-9,\s]+)\)", txt)):
        nums = [int(x.strip()) for x in m.group(1).split(",") if x.strip().isdigit()]
        if len(nums) >= 4:
            dec = "".join(chr(n) for n in nums if 0 <= n <= 0x10FFFF)
            out["findings"].append(f"js_fromCharCode_{idx}")
            out["blobs"].append((f"js_fromCharCode_{idx}", dec))

    # 3. JS atob("...")
    for idx, m in enumerate(re.finditer(r"""atob\(\s*["']([A-Za-z0-9+/=]+)["']\s*\)""", txt)):
        try:
            dec = base64.b64decode(m.group(1)).decode("utf-8", errors="ignore")
            out["findings"].append(f"js_atob_{idx}")
            out["blobs"].append((f"js_atob_{idx}", dec))
        except Exception:
            pass

    # 4. Hex/Unicode escape sequences (\x43\x54\x46...)
    for idx, m in enumerate(re.finditer(r"(?:\\x[0-9a-fA-F]{2}){4,}", txt)):
        try:
            hx = m.group(0).replace("\\x", "")
            dec = bytes.fromhex(hx).decode("utf-8", errors="ignore")
            if is_printable_text(dec):
                out["findings"].append(f"hex_escapes_{idx}")
                out["blobs"].append((f"hex_escapes_{idx}", dec))
        except Exception:
            pass

    # 5. Byte/int arrays in Python/C/JS (e.g., [0x21, 0x36, ...] or {67, 84, 70, ...}) -> direct + XOR sweep
    for idx, m in enumerate(re.finditer(r"[\[{]\s*((?:(?:0x[0-9a-fA-F]{1,2}|\d{1,3})\s*,\s*){5,}(?:0x[0-9a-fA-F]{1,2}|\d{1,3}))\s*[\]}]", txt)):
        toks = [t.strip() for t in m.group(1).split(",") if t.strip()]
        try:
            arr = bytes(int(t, 16) if t.lower().startswith("0x") else int(t) for t in toks if (int(t, 16) if t.lower().startswith("0x") else int(t)) < 256)
        except Exception:
            continue
        if len(arr) >= 6:
            plain = arr.decode("utf-8", errors="ignore")
            if is_printable_text(plain, 0.90):
                out["blobs"].append((f"byte_array_plain_{idx}", plain))
            for hit in xor_crib_solve(arr):
                out["findings"].append(f"byte_array_xor_{idx}:{hit['method']}")
                out["blobs"].append((f"byte_array_xor_{idx}", hit["decoded"]))
            # Also check simple +/- Caesar byte shift (1..32)
            for delta in range(-32, 33):
                if delta == 0:
                    continue
                shifted = bytes((b + delta) & 0xFF for b in arr)
                stxt = shifted.decode("utf-8", errors="ignore")
                if _has_flag_hint(stxt) and is_printable_text(stxt, 0.90):
                    out["findings"].append(f"byte_array_shift({delta:+d})")
                    out["blobs"].append((f"byte_array_shift_{idx}", stxt))

    return out


# ==============================================================================
# 9. OSINT METADATA & INDICATOR INTELLIGENCE
# ==============================================================================

def extract_osint_metadata(path: Path) -> dict[str, Any]:
    """Extract metadata & OSINT indicators from challenge-supplied files."""
    if not path.is_file():
        return {}
    raw = path.read_bytes()
    txt = raw.decode("utf-8", errors="ignore")
    emails = sorted(set(re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", txt)))[:20]
    urls = sorted(set(re.findall(r"https?://[^\s\"'<>]{5,180}", txt)))[:25]
    md5s = sorted(set(re.findall(r"\b[a-fA-F0-9]{32}\b", txt)))[:15]
    sha256s = sorted(set(re.findall(r"\b[a-fA-F0-9]{64}\b", txt)))[:15]
    pdf_meta: dict[str, str] = {}
    if raw.startswith(b"%PDF-"):
        for field in ("Author", "Creator", "Producer", "Title", "Subject", "Keywords"):
            m = re.search(rf"/{field}\s*\(([^)]{{1,200}})\)", txt)
            if m:
                pdf_meta[field] = m.group(1)
    exif_summary: dict[str, str] = {}
    try:
        proc = subprocess.run(["exiftool", "-j", str(path)], capture_output=True, text=True, timeout=6)
        if proc.returncode == 0 and proc.stdout.strip():
            data = json.loads(proc.stdout)
            if isinstance(data, list) and data:
                for k in ("Author", "Artist", "Comment", "UserComment", "XPComment", "ImageDescription", "GPSPosition", "GPSLatitude", "GPSLongitude", "Software", "Make", "Model", "CreateDate"):
                    if k in data[0]:
                        exif_summary[k] = str(data[0][k])
    except Exception:
        pass
    return {
        "sha256": hashlib.sha256(raw).hexdigest(),
        "size_bytes": len(raw),
        "emails": emails,
        "urls": urls,
        "md5_hashes": md5s,
        "sha256_hashes": sha256s,
        "pdf_metadata": pdf_meta,
        "exif_metadata": exif_summary,
    }


# ==============================================================================
# 10. MULTI-FILE CORRELATION, HASTAD RSA, RC4 & ADVANCED WEB CTF AUDITORS
# ==============================================================================

def arc4_crypt(data: bytes, key: bytes) -> bytes:
    """Pure-Python ARC4/RC4 stream cipher implementation."""
    if not key or not data:
        return b""
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    i = j = 0
    out = bytearray()
    for byte in data:
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out.append(byte ^ s[(s[i] + s[j]) & 0xFF])
    return bytes(out)


def solve_hastad_broadcast_e3(pairs: list[tuple[int, int]]) -> dict[str, Any]:
    """Chinese Remainder Theorem + integer cube root for Hastad e=3 broadcast RSA."""
    if len(pairs) < 3:
        return {"solved": False}
    try:
        (c1, n1), (c2, n2), (c3, n3) = pairs[:3]
        prod = n1 * n2 * n3
        m1, m2, m3 = prod // n1, prod // n2, prod // n3
        t1 = c1 * m1 * pow(m1, -1, n1)
        t2 = c2 * m2 * pow(m2, -1, n2)
        t3 = c3 * m3 * pow(m3, -1, n3)
        c_comb = (t1 + t2 + t3) % prod
        root, exact = _iroot(3, c_comb)
        if exact:
            return {"solved": True, "attack": "hastad_broadcast_e3", "m": root, "plaintext": _int_to_text(root)}
    except Exception:
        pass
    return {"solved": False}


def audit_web_ctf_artifacts(text: str, extra_secrets: tuple[str, ...] = ()) -> dict[str, Any]:
    """
    Audit Web CTF HTTP bodies, JS bundles, OpenAPI/GraphQL schemas, JWTs,
    and client source maps for secrets and security weaknesses.
    """
    h = harvest_web_artifacts(text)
    findings: list[str] = []
    decoded_secrets: list[tuple[str, str]] = []

    # Weak HMAC-HS256 JWT verification check against small educational/companion dictionary
    import hmac
    cand_secrets = list(dict.fromkeys([
        "secret", "password", "123456", "admin", "strix", "ctf", "jwt_secret",
        "supersecret", "changeme", "devsecret", "key", "test", *extra_secrets,
    ]))[:40]
    jwts_raw = list(dict.fromkeys(re.findall(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", text)))[:10]
    for tok in jwts_raw:
        parts = tok.split(".")
        if len(parts) == 3:
            decoded = decode_jwt_token(tok)
            if decoded:
                alg = str(decoded["header"].get("alg", "")).upper()
                if alg == "NONE":
                    findings.append("jwt_alg_none_accepted")
                    decoded_secrets.append(("jwt_alg_none", decoded["raw_decoded"]))
                elif alg == "HS256":
                    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
                    sig_b64 = parts[2].rstrip("=")
                    for sec in cand_secrets:
                        mac = base64.urlsafe_b64encode(hmac.new(sec.encode("utf-8"), signing_input, hashlib.sha256).digest()).decode("ascii").rstrip("=")
                        if hmac.compare_digest(mac, sig_b64):
                            findings.append(f"jwt_weak_hs256_secret:{sec}")
                            decoded_secrets.append((f"jwt_cracked({sec})", decoded["raw_decoded"]))
                            break

    # GraphQL / OpenAPI / Source-map / CORS / Cache disclosures
    if re.search(r"__schema|GraphQL|IntrospectionQuery", text, re.I):
        findings.append("graphql_schema_present")
    if re.search(r'"openapi"\s*:|"swagger"\s*:|"paths"\s*:\s*\{', text, re.I):
        findings.append("openapi_spec_exposed")
        for ep in re.findall(r'"(/[^"\s]{2,80})"\s*:\s*\{', text)[:25]:
            if ep not in h["endpoints"]:
                h["endpoints"].append(ep)
    if '"sourcesContent"' in text or '"mappings"' in text:
        findings.append("js_sourcemap_exposed")
        for sm in re.findall(r'"sourcesContent"\s*:\s*\[(.*?)\]', text, re.S)[:3]:
            decoded_secrets.append(("sourcemap_src", sm[:4000]))
    if re.search(r"Access-Control-Allow-Origin\s*:\s*\*", text, re.I) and re.search(r"Access-Control-Allow-Credentials\s*:\s*true", text, re.I):
        findings.append("cors_wildcard_credentials_misconfig")
    if re.search(r"X-Cache\s*:|Surrogate-Key\s*:|X-Debug|X-Flag", text, re.I):
        findings.append("cache_or_debug_header_clue")

    h["security_findings"] = sorted(set(findings))
    h["decoded_secrets"] = decoded_secrets
    return h


def correlate_multi_file_secrets(artifact_paths: list[str]) -> list[tuple[str, str, str]]:
    """
    Correlate companion challenge files (e.g., key + ciphertext, PEM pubkey + RSA ciphertext,
    passwords/hints + ZIP/XOR/RC4/Vigenere/JWT payloads).
    """
    out_blobs: list[tuple[str, str, str]] = []
    if len(artifact_paths) < 2:
        return out_blobs
    loaded: list[tuple[Path, bytes, str]] = []
    for ap in artifact_paths[:10]:
        p = Path(ap)
        if p.is_file() and 0 < p.stat().st_size <= 262144:
            raw = p.read_bytes()
            txt = raw.decode("utf-8", errors="ignore")
            loaded.append((p, raw, txt))
    if len(loaded) < 2:
        return out_blobs

    # Collect candidate keys/secrets & RSA params across all companion files
    cand_keys: list[tuple[str, bytes]] = []
    rsa_combined_txt = "\n".join(txt for _, _, txt in loaded if txt)
    hastad_pairs: list[tuple[int, int]] = []
    for p, raw, txt in loaded:
        if "PUBLIC KEY" in txt or ("n" in txt and "e" in txt):
            rp = parse_rsa_params_from_text(txt)
            if "n" in rp and "c" in rp:
                hastad_pairs.append((rp["c"], rp["n"]))
        for m in re.finditer(r"(?:key|secret|password|pass|rc4_key|xor_key)\s*[:=]\s*['\"]?([A-Za-z0-9_!@#$%^&*\-.+/=]{3,64})['\"]?", txt, re.I):
            val = m.group(1).strip()
            cand_keys.append((f"{p.name}:{val}", val.encode("utf-8")))
            if len(val) >= 4 and len(val) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", val):
                cand_keys.append((f"{p.name}:hex({val[:12]})", bytes.fromhex(val)))
        if len(raw) <= 64 and ("key" in p.name.lower() or "pass" in p.name.lower() or "secret" in p.name.lower()):
            stripped = txt.strip()
            if 3 <= len(stripped) <= 64:
                cand_keys.append((p.name, stripped.encode("utf-8")))
                if len(stripped) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", stripped):
                    cand_keys.append((f"{p.name}:hex", bytes.fromhex(stripped)))

    # Try combined RSA params (e.g. key.pub + cipher.txt)
    if rsa_combined_txt:
        rp = parse_rsa_params_from_text(rsa_combined_txt)
        if "c" in rp and "e" in rp and ("n" in rp or ("p" in rp and "q" in rp)):
            rres = solve_weak_rsa(n=rp.get("n"), e=rp.get("e"), c=rp.get("c"), p=rp.get("p"), q=rp.get("q"), e2=rp.get("e2"), c2=rp.get("c2"))
            if rres.get("solved") and rres.get("plaintext"):
                out_blobs.append(("multi_file_rsa", f"multifile_{rres['attack']}", str(rres["plaintext"])))
    if len(hastad_pairs) >= 3:
        hres = solve_hastad_broadcast_e3(hastad_pairs)
        if hres.get("solved") and hres.get("plaintext"):
            out_blobs.append(("multi_file_hastad_e3", "hastad_broadcast_e3", str(hres["plaintext"])))

    # Try companion keys on encrypted binary/hex payloads AND password-protected ZIPs
    for kname, kbytes in cand_keys[:12]:
        for p, raw, txt in loaded:
            if kname.startswith(p.name + ":") or kname == p.name:
                continue
            targets: list[tuple[str, bytes]] = [(p.name, raw)]
            if txt:
                for hx in re.findall(r"\b[0-9a-fA-F]{16,1024}\b", txt)[:3]:
                    if len(hx) % 2 == 0:
                        targets.append((f"{p.name}:hex", bytes.fromhex(hx)))
            for tname, tbytes in targets:
                if len(tbytes) <= 4096:
                    for alg_name, dec_b in (("xor", xor_bytes(tbytes, kbytes)), ("rc4", arc4_crypt(tbytes, kbytes))):
                        try:
                            s = dec_b.decode("utf-8", errors="strict")
                        except Exception:
                            continue
                        if _has_flag_hint(s) and is_printable_text(s, 0.90):
                            out_blobs.append((f"{tname}+{kname}[{alg_name}]", f"multifile_{alg_name}", s))
            if raw.startswith(b"PK\x03\x04"):
                try:
                    pw = kbytes
                    with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                        for nm in zf.namelist()[:10]:
                            try:
                                dec_z = zf.read(nm, pwd=pw).decode("utf-8", errors="ignore")
                                if _has_flag_hint(dec_z):
                                    out_blobs.append((f"{p.name}:{nm}[pwd={kname}]", "multifile_zip_pwd", dec_z))
                            except Exception:
                                pass
                except Exception:
                    pass
    return out_blobs


# Convenience re-exports from `intelligence.category_analyzers` (optional guarded load)
try:
    from intelligence.category_analyzers import (
        analyze_aes_with_companion_keys,
        analyze_apk_or_dex,
        analyze_crash_dump_and_cyclic,
        analyze_crypto_artifacts,
        analyze_elf_capstone_xor,
        analyze_forensics_or_stego_artifact,
        analyze_misc_artifact,
        analyze_pcap_deep,
        analyze_pyc_bytecode,
        analyze_re_artifact,
        analyze_rsa_suite,
        analyze_wav_lsb_and_morse,
        audit_cloud_container_config,
        carve_raw_disk_magic,
        carve_sqlite_and_wal,
        convert_exif_gps_and_correlate,
        decode_baconian,
        decode_base58,
        decode_polybius,
        decrypt_affine,
        decrypt_columnar_transposition,
        dh_bsgs,
        inspect_ooxml_or_zip_metadata,
        inspect_pdf_deep,
        inspect_png_ihdr_and_lsb,
        interpret_brainfuck_ook,
        parse_java_class,
        parse_wasm_module,
        recover_lcg_params,
        scan_git_repository,
        solve_modular_crt,
        solve_modular_polynomial,
    )
except Exception:
    pass
