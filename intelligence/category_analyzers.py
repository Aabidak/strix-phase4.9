#!/usr/bin/env python3
"""
STRIX CTF Multi-Category Deterministic Static & Mathematical Analyzers
(`intelligence/category_analyzers.py`).

All analyzers are pure-Python or use installed standard scientific/forensic
libraries gracefully via optional imports (`cryptography`, `sympy`, `capstone`,
`PIL`, `yaml`, `pypdf`). ZERO untrusted binary/code execution on the host.
Every public analyzer returns a structured dictionary:
    {
        "ok": bool,
        "analyzer": str,
        "observations": list[dict[str, Any]],
        "blobs": list[tuple[str, str, str]],  # (source, method, text)
        "errors": list[str],
    }
"""
from __future__ import annotations

import base64
import dis
import gzip
import hashlib
import io
import json
import marshal
import math
import re
import sqlite3
import struct
import tarfile
import urllib.parse
import wave
import xml.etree.ElementTree as ET
import zipfile
import zlib
from pathlib import Path
from typing import Any

# Optional dependency imports (graceful degradation when missing)
try:
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    from cryptography.hazmat.primitives import padding as crypto_padding

    _HAS_CRYPTOGRAPHY = True
except Exception:
    _HAS_CRYPTOGRAPHY = False

try:
    import sympy as _sympy
    from sympy.ntheory.modular import crt as _sympy_crt

    _HAS_SYMPY = True
except Exception:
    _HAS_SYMPY = False

try:
    import capstone as _capstone

    _HAS_CAPSTONE = True
except Exception:
    _HAS_CAPSTONE = False

try:
    from PIL import Image as _PILImage, ExifTags as _ExifTags

    _HAS_PIL = True
except Exception:
    _HAS_PIL = False

try:
    import yaml as _yaml

    _HAS_YAML = True
except Exception:
    _HAS_YAML = False

try:
    from pypdf import PdfReader as _PdfReader

    _HAS_PYPDF = True
except Exception:
    _HAS_PYPDF = False


_COMMON_FLAG_PAT = re.compile(r"(?:CTF|FLAG|flag|picoCTF|HTB|THM|DUCTF|CSAW|UIUCTF|SECCON|STRIX)\{[^}\r\n]{2,128}\}")
_GENERIC_BRACE_PAT = re.compile(r"[A-Za-z0-9_]{2,16}\{[A-Za-z0-9_.\-!@#$%^&*+=:/? ]{3,128}\}")
_ASCII_RUN_PAT = re.compile(rb"[\x20-\x7e]{5,}")

_BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_BASE58_MAP = {ch: idx for idx, ch in enumerate(_BASE58_ALPHABET)}

_BACON_26 = {
    "AAAAA": "A", "AAAAB": "B", "AAABA": "C", "AAABB": "D", "AABAA": "E",
    "AABAB": "F", "AABBA": "G", "AABBB": "H", "ABAAA": "I", "ABAAB": "J",
    "ABABA": "K", "ABABB": "L", "ABBAA": "M", "ABBAB": "N", "ABBBA": "O",
    "ABBBB": "P", "BAAAA": "Q", "BAAAB": "R", "BAABA": "S", "BAABB": "T",
    "BABAA": "U", "BABAB": "V", "BABBA": "W", "BABBB": "X", "BBAAA": "Y",
    "BBAAB": "Z",
}
_BACON_24 = {
    "AAAAA": "A", "AAAAB": "B", "AAABA": "C", "AAABB": "D", "AABAA": "E",
    "AABAB": "F", "AABBA": "G", "AABBB": "H", "ABAAA": "I", "ABAAB": "K",
    "ABABA": "L", "ABABB": "M", "ABBAA": "N", "ABBAB": "O", "ABBBA": "P",
    "ABBBB": "Q", "BAAAA": "R", "BAAAB": "S", "BAABA": "T", "BAABB": "U",
    "BABAA": "W", "BABAB": "X", "BABBA": "Y", "BABBB": "Z",
}

_POLYBIUS_GRID = "ABCDEFGHIKLMNOPQRSTUVWXYZ"

_MORSE_TABLE: dict[str, str] = {
    ".-": "A", "-...": "B", "-.-.": "C", "-..": "D", ".": "E", "..-.": "F",
    "--.": "G", "....": "H", "..": "I", ".---": "J", "-.-": "K", ".-..": "L",
    "--": "M", "-.": "N", "---": "O", ".--.": "P", "--.-": "Q", ".-.": "R",
    "...": "S", "-": "T", "..-": "U", "...-": "V", ".--": "W", "-..-": "X",
    "-.--": "Y", "--..": "Z", "-----": "0", ".----": "1", "..---": "2",
    "...--": "3", "....-": "4", ".....": "5", "-....": "6", "--...": "7",
    "---..": "8", "----.": "9", "..--.-": "_", "-.-.--": "!", "-....-": "-",
    ".-.-.-": ".", "--..--": ",",
}

_MAGIC_CARVE_SIGS: tuple[tuple[str, bytes], ...] = (
    ("ZIP", b"PK\x03\x04"),
    ("PNG", b"\x89PNG\r\n\x1a\n"),
    ("JPEG", b"\xff\xd8\xff"),
    ("PDF", b"%PDF-"),
    ("GZIP", b"\x1f\x8b\x08"),
    ("ELF", b"\x7fELF"),
)


def _make_result(analyzer: str) -> dict[str, Any]:
    return {"ok": False, "analyzer": analyzer, "observations": [], "blobs": [], "errors": []}


def _is_printable(s: str, min_ratio: float = 0.85) -> bool:
    if not s:
        return False
    good = sum(1 for ch in s if ch in "\r\n\t" or 32 <= ord(ch) <= 126)
    return (good / len(s)) >= min_ratio


def _has_flag_like(s: str) -> bool:
    return bool(_COMMON_FLAG_PAT.search(s) or _GENERIC_BRACE_PAT.search(s))


def _redact_secret(val: str) -> str:
    v = str(val or "")
    if len(v) <= 6:
        return "***"
    return f"{v[:3]}...{v[-2:]} (len={len(v)})"


def _int_to_utf8(m: int) -> str:
    if m <= 0:
        return ""
    ln = (m.bit_length() + 7) // 8
    raw = m.to_bytes(ln, "big")
    try:
        s = raw.decode("utf-8", errors="strict")
        return s if _is_printable(s, 0.85) else raw.decode("latin-1", errors="ignore")
    except Exception:
        return raw.decode("utf-8", errors="ignore")


def _egcd(a: int, b: int) -> tuple[int, int, int]:
    if a == 0:
        return b, 0, 1
    g, y, x = _egcd(b % a, a)
    return g, x - (b // a) * y, y


def _iroot(k: int, n: int) -> tuple[int, bool]:
    if n < 0:
        return 0, False
    if n < 2 or k == 1:
        return n, True
    hi = 1
    while hi**k <= n:
        hi *= 2
    lo = hi // 2
    while lo < hi:
        mid = (lo + hi) // 2
        if mid**k < n:
            lo = mid + 1
        else:
            hi = mid
    return lo, (lo**k == n)


def _english_score(s: str) -> float:
    if not s:
        return -10.0
    freq = {
        "E": 12.7, "T": 9.1, "A": 8.2, "O": 7.5, "I": 7.0, "N": 6.7, "S": 6.3,
        "H": 6.1, "R": 6.0, "D": 4.3, "L": 4.0, "C": 2.8, "U": 2.8, "M": 2.4,
        "W": 2.4, "F": 2.2, "G": 2.0, "Y": 2.0, "P": 1.9, "B": 1.5, "V": 1.0,
        "K": 0.8, " ": 14.0, "_": 3.0, "{": 1.0, "}": 1.0,
    }
    score = sum(freq.get(ch.upper(), 0.1 if ch.isalnum() else -0.8) for ch in s) / len(s)
    if _COMMON_FLAG_PAT.search(s):
        score += 20.0
    elif _GENERIC_BRACE_PAT.search(s):
        score += 8.0
    return score


# ==============================================================================
# 1. CRYPTO / MATH ANALYZERS
# ==============================================================================

def _extract_key_iv_candidates(texts: list[str]) -> tuple[list[bytes], list[bytes]]:
    keys: list[bytes] = []
    ivs: list[bytes] = []
    seen_k: set[bytes] = set()
    seen_i: set[bytes] = set()

    def _add_bytes(bucket: list[bytes], seen: set[bytes], val: bytes, valid_lens: tuple[int, ...]) -> None:
        if len(val) in valid_lens and val not in seen:
            seen.add(val)
            bucket.append(val)

    for txt in texts:
        if not txt:
            continue
        for m in re.finditer(r"(?:aes_?)?key\s*[:=]\s*['\"]?([A-Za-z0-9+/=_\-!@#$%^&*]{8,96})['\"]?", txt, re.I):
            raw = m.group(1)
            for cand in _decode_key_material(raw):
                _add_bytes(keys, seen_k, cand, (16, 24, 32))
        for m in re.finditer(r"\b(?:iv|nonce)\s*[:=]\s*['\"]?([A-Za-z0-9+/=_\-]{8,64})['\"]?", txt, re.I):
            raw = m.group(1)
            for cand in _decode_key_material(raw):
                _add_bytes(ivs, seen_i, cand, (12, 16))
        for hm in re.findall(r"\b[0-9a-fA-F]{24}\b|\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{48}\b|\b[0-9a-fA-F]{64}\b", txt):
            try:
                hb = bytes.fromhex(hm)
                if len(hb) in (16, 24, 32):
                    _add_bytes(keys, seen_k, hb, (16, 24, 32))
                if len(hb) in (12, 16):
                    _add_bytes(ivs, seen_i, hb, (12, 16))
            except Exception:
                pass
    return keys[:16], ivs[:16]


def _decode_key_material(raw: str) -> list[bytes]:
    out: list[bytes] = []
    if re.fullmatch(r"[0-9a-fA-F]+", raw) and len(raw) % 2 == 0:
        try:
            out.append(bytes.fromhex(raw))
        except Exception:
            pass
    try:
        pad = raw + "=" * ((4 - len(raw) % 4) % 4)
        out.append(base64.b64decode(pad))
    except Exception:
        pass
    out.append(raw.encode("utf-8"))
    return out


def _unpad_pkcs7_or_raw(pt: bytes) -> bytes | None:
    if not pt:
        return None
    if len(pt) % 16 == 0 and _HAS_CRYPTOGRAPHY:
        try:
            unpadder = crypto_padding.PKCS7(128).unpadder()
            return unpadder.update(pt) + unpadder.finalize()
        except Exception:
            pass
    stripped = pt.rstrip(b"\x00")
    if stripped and _is_printable(stripped.decode("utf-8", errors="ignore"), 0.90):
        return stripped
    return None


def analyze_aes_with_companion_keys(
    cipher_candidates: list[tuple[str, bytes]],
    context_texts: list[str],
) -> dict[str, Any]:
    """Decrypt AES-ECB/CBC/CTR/GCM ciphertexts when companion key/IV/nonce appear in context."""
    res = _make_result("aes_companion_key_decrypt")
    if not _HAS_CRYPTOGRAPHY:
        res["errors"].append("cryptography library unavailable")
        return res
    keys, ivs = _extract_key_iv_candidates(context_texts)
    if not keys or not cipher_candidates:
        return res

    # Also support key derived via sha256(key_raw) is not guessed blindly — only explicit key bytes
    for src, ct in cipher_candidates[:12]:
        if len(ct) < 12:
            continue
        for key in keys:
            # 1. ECB (16-byte aligned)
            if len(ct) % 16 == 0:
                try:
                    dec = Cipher(algorithms.AES(key), modes.ECB()).decryptor()
                    raw_pt = dec.update(ct) + dec.finalize()
                    pt = _unpad_pkcs7_or_raw(raw_pt)
                    if pt:
                        txt = pt.decode("utf-8", errors="strict")
                        if _is_printable(txt, 0.90) and (_has_flag_like(txt) or _english_score(txt) > 3.5):
                            res["observations"].append({"mode": "AES-ECB", "source": src, "key_len": len(key), "preview": txt[:120]})
                            res["blobs"].append((f"{src} [AES-ECB]", "crypto_aes_ecb", txt[:4096]))
                except Exception:
                    pass

            # 2. CBC (explicit IVs + prefixed 16-byte IV)
            cbc_pairs: list[tuple[str, bytes, bytes]] = [(f"iv_explicit", iv, ct) for iv in ivs if len(iv) == 16 and len(ct) % 16 == 0]
            if len(ct) >= 32 and len(ct) % 16 == 0:
                cbc_pairs.append(("iv_prefixed", ct[:16], ct[16:]))
            for iv_mode, iv, body in cbc_pairs:
                if len(body) == 0 or len(body) % 16 != 0:
                    continue
                try:
                    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
                    raw_pt = dec.update(body) + dec.finalize()
                    pt = _unpad_pkcs7_or_raw(raw_pt)
                    if pt:
                        txt = pt.decode("utf-8", errors="strict")
                        if _is_printable(txt, 0.90) and (_has_flag_like(txt) or _english_score(txt) > 3.5):
                            res["observations"].append({"mode": "AES-CBC", "iv_source": iv_mode, "source": src, "key_len": len(key), "preview": txt[:120]})
                            res["blobs"].append((f"{src} [AES-CBC:{iv_mode}]", "crypto_aes_cbc", txt[:4096]))
                except Exception:
                    pass

            # 3. CTR (explicit 16-byte nonce + prefixed 16-byte nonce)
            ctr_pairs: list[tuple[str, bytes, bytes]] = [("nonce_explicit", iv, ct) for iv in ivs if len(iv) == 16]
            if len(ct) > 16:
                ctr_pairs.append(("nonce_prefixed", ct[:16], ct[16:]))
            for n_mode, nonce, body in ctr_pairs:
                if not body:
                    continue
                try:
                    dec = Cipher(algorithms.AES(key), modes.CTR(nonce)).decryptor()
                    pt = dec.update(body) + dec.finalize()
                    txt = pt.decode("utf-8", errors="strict")
                    if _is_printable(txt, 0.92) and (_has_flag_like(txt) or _english_score(txt) > 4.0):
                        res["observations"].append({"mode": "AES-CTR", "nonce_source": n_mode, "source": src, "key_len": len(key), "preview": txt[:120]})
                        res["blobs"].append((f"{src} [AES-CTR:{n_mode}]", "crypto_aes_ctr", txt[:4096]))
                except Exception:
                    pass

            # 4. GCM (explicit 12/16-byte nonce + prefixed 12-byte nonce, tag at tail)
            aead = AESGCM(key)
            gcm_pairs: list[tuple[str, bytes, bytes]] = [("nonce_explicit", iv, ct) for iv in ivs if len(iv) in (12, 16) and len(ct) >= 17]
            if len(ct) >= 29:
                gcm_pairs.append(("nonce_prefixed_12", ct[:12], ct[12:]))
            for n_mode, nonce, body in gcm_pairs:
                try:
                    pt = aead.decrypt(nonce, body, None)
                    txt = pt.decode("utf-8", errors="strict")
                    if _is_printable(txt, 0.90):
                        res["observations"].append({"mode": "AES-GCM", "nonce_source": n_mode, "source": src, "key_len": len(key), "preview": txt[:120]})
                        res["blobs"].append((f"{src} [AES-GCM:{n_mode}]", "crypto_aes_gcm", txt[:4096]))
                except Exception:
                    pass

    res["ok"] = bool(res["blobs"])
    return res


def solve_modular_crt(congruences: list[tuple[int, int]]) -> dict[str, Any]:
    """Solve x ≡ a_i (mod m_i) using SymPy CRT (with pure-Python fallback)."""
    res = _make_result("modular_crt")
    if len(congruences) < 2:
        res["errors"].append("need_at_least_two_congruences")
        return res
    rems = [int(a) for a, _ in congruences]
    mods = [int(m) for _, m in congruences]
    if _HAS_SYMPY:
        ans = _sympy_crt(mods, rems)
        if ans is None:
            res["errors"].append("no_crt_solution")
            return res
        x, mod = int(ans[0]), int(ans[1])
    else:
        x, mod = rems[0] % mods[0], mods[0]
        for a, m in zip(rems[1:], mods[1:]):
            g, s, _ = _egcd(mod, m)
            if (a - x) % g != 0:
                res["errors"].append("incompatible_congruences")
                return res
            lcm = (mod // g) * m
            x = (x + mod * (((a - x) // g) * s % (m // g))) % lcm
            mod = lcm
    txt = _int_to_utf8(x)
    res["ok"] = True
    res["observations"].append({"x": x, "modulus": mod, "utf8_preview": txt[:120] if _is_printable(txt, 0.85) else ""})
    if _is_printable(txt, 0.85):
        res["blobs"].append(("crt_solution", "crypto_crt_solve", txt))
    return res


def solve_modular_polynomial(coeffs_high_to_low: list[int], modulus: int) -> dict[str, Any]:
    """Solve a_n*x^n + ... + a_0 ≡ 0 (mod p) via SymPy."""
    res = _make_result("modular_polynomial")
    if not _HAS_SYMPY:
        res["errors"].append("sympy library unavailable")
        return res
    try:
        x = _sympy.Symbol("x")
        poly_expr = sum(int(c) * (x ** (len(coeffs_high_to_low) - 1 - i)) for i, c in enumerate(coeffs_high_to_low))
        poly = _sympy.Poly(poly_expr, x, domain=_sympy.GF(int(modulus)))
        roots = [int(r) % int(modulus) for r in poly.ground_roots()] if len(coeffs_high_to_low) <= 2 else []
        if not roots:
            # Factor over GF(modulus) for linear roots
            _, factors = poly.factor_list()
            for fac, _mult in factors:
                if fac.degree() == 1:
                    c1, c0 = int(fac.all_coeffs()[0]), int(fac.all_coeffs()[1])
                    inv = pow(c1, -1, int(modulus))
                    roots.append((-c0 * inv) % int(modulus))
        roots = sorted(set(roots))
        res["ok"] = bool(roots)
        res["observations"].append({"modulus": int(modulus), "roots": roots})
        for r in roots[:8]:
            txt = _int_to_utf8(r)
            if _is_printable(txt, 0.85):
                res["blobs"].append((f"poly_root={r}", "crypto_mod_poly", txt))
    except Exception as exc:
        res["errors"].append(str(exc)[:180])
    return res


def rsa_pollard_p_minus_1(n: int, bound: int = 50000) -> int | None:
    """Pollard's p-1 factorization for B-smooth (p-1)."""
    if n <= 2 or n % 2 == 0:
        return 2 if n % 2 == 0 else None
    a = 2
    for j in range(2, bound + 1):
        a = pow(a, j, n)
        if j % 64 == 0:
            g = math.gcd(a - 1, n)
            if 1 < g < n:
                return g
            if g == n:
                return None
    g = math.gcd(a - 1, n)
    return g if 1 < g < n else None


def rsa_wiener(e: int, n: int) -> int | None:
    """Continued-fraction Wiener attack for small RSA private exponent d."""
    cf: list[int] = []
    num, den = e, n
    while den and len(cf) < 4096:
        q = num // den
        cf.append(q)
        num, den = den, num - q * den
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
                p, q = (b + s) // 2, (b - s) // 2
                if p > 1 and q > 1 and p * q == n:
                    return d
    return None


def rsa_fermat(n: int, max_steps: int = 100000) -> tuple[int, int] | None:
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


def rsa_hastad_e3(pairs: list[tuple[int, int]]) -> dict[str, Any]:
    if len(pairs) < 3:
        return {"solved": False, "error": "need_three_pairs"}
    crt_res = solve_modular_crt(pairs[:3])
    if not crt_res["ok"]:
        return {"solved": False, "error": "crt_failed"}
    x = int(crt_res["observations"][0]["x"])
    m, exact = _iroot(3, x)
    if not exact:
        return {"solved": False, "error": "cube_root_not_exact"}
    return {"solved": True, "attack": "hastad_e3", "m": m, "plaintext": _int_to_utf8(m)}


def rsa_common_modulus(n: int, e1: int, c1: int, e2: int, c2: int) -> dict[str, Any]:
    g, s1, s2 = _egcd(e1, e2)
    if g != 1:
        return {"solved": False, "error": "exponents_not_coprime"}
    p1 = pow(c1, s1, n) if s1 >= 0 else pow(pow(c1, -1, n), -s1, n)
    p2 = pow(c2, s2, n) if s2 >= 0 else pow(pow(c2, -1, n), -s2, n)
    m = (p1 * p2) % n
    return {"solved": True, "attack": "common_modulus", "m": m, "plaintext": _int_to_utf8(m)}


def analyze_rsa_suite(
    *,
    n: int | None = None,
    e: int | None = None,
    c: int | None = None,
    e2: int | None = None,
    c2: int | None = None,
    hastad_pairs: list[tuple[int, int]] | None = None,
) -> dict[str, Any]:
    """Unified weak-RSA analyzer (Pollard p-1, Wiener, Fermat, Hastad e=3, common modulus)."""
    res = _make_result("rsa_suite")
    if hastad_pairs:
        h = rsa_hastad_e3(hastad_pairs)
        if h.get("solved"):
            res["ok"] = True
            res["observations"].append(h)
            res["blobs"].append(("rsa:hastad_e3", "crypto_rsa_hastad", str(h["plaintext"])))
            return res
    if n and e and c and e2 and c2:
        cm = rsa_common_modulus(n, e, c, e2, c2)
        if cm.get("solved"):
            res["ok"] = True
            res["observations"].append(cm)
            res["blobs"].append(("rsa:common_modulus", "crypto_rsa_common_mod", str(cm["plaintext"])))
            return res
    if not (n and e and c):
        res["errors"].append("missing_n_e_c")
        return res

    # Textbook unpadded small-exponent RSA (m^e < n -> exact integer e-th root)
    if 2 <= e <= 17:
        root, exact = _iroot(e, c)
        if exact and root > 0:
            pt = _int_to_utf8(root)
            if pt and _is_printable(pt, 0.7):
                res["ok"] = True
                res["observations"].append({"attack": f"exact_eth_root_e{e}", "e": e, "m": root, "plaintext": pt})
                res["blobs"].append((f"rsa:exact_root_e{e}", "crypto_rsa_small_e", pt))
                return res

    d_w = rsa_wiener(e, n)
    if d_w:
        m = pow(c, d_w, n)
        pt = _int_to_utf8(m)
        res["ok"] = True
        res["observations"].append({"attack": "wiener", "d": d_w, "m": m, "plaintext": pt})
        res["blobs"].append(("rsa:wiener", "crypto_rsa_wiener", pt))
        return res

    ferm = rsa_fermat(n)
    if ferm:
        fp, fq = ferm
        phi = (fp - 1) * (fq - 1)
        if math.gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            pt = _int_to_utf8(pow(c, d, n))
            res["ok"] = True
            res["observations"].append({"attack": "fermat", "p": fp, "q": fq, "d": d, "plaintext": pt})
            res["blobs"].append(("rsa:fermat", "crypto_rsa_fermat", pt))
            return res

    fp = rsa_pollard_p_minus_1(n)
    if fp and n % fp == 0:
        fq = n // fp
        phi = (fp - 1) * (fq - 1)
        if math.gcd(e, phi) == 1:
            d = pow(e, -1, phi)
            pt = _int_to_utf8(pow(c, d, n))
            res["ok"] = True
            res["observations"].append({"attack": "pollard_p_minus_1", "p": fp, "q": fq, "d": d, "plaintext": pt})
            res["blobs"].append(("rsa:pollard_p_minus_1", "crypto_rsa_pollard_pm1", pt))
            return res

    res["errors"].append("unsolved_by_bounded_rsa_suite")
    return res


def dh_bsgs(g: int, h: int, p: int, max_steps: int = 100000) -> dict[str, Any]:
    """Baby-step Giant-step discrete logarithm solver: find x with g^x ≡ h (mod p)."""
    res = _make_result("dh_bsgs")
    if p <= 2:
        res["errors"].append("invalid_prime_modulus")
        return res
    order_est = p - 1
    m = min(max_steps, math.isqrt(order_est) + 1)
    table: dict[int, int] = {}
    cur = 1
    for j in range(m):
        table[cur] = j
        cur = (cur * g) % p
    try:
        inv_gm = pow(pow(g, m, p), -1, p)
    except ValueError:
        res["errors"].append("generator_not_invertible")
        return res
    gamma = h % p
    for i in range(m + 2):
        if gamma in table:
            x = i * m + table[gamma]
            if pow(g, x, p) == h % p:
                res["ok"] = True
                res["observations"].append({"x": x, "g": g, "h": h, "p": p})
                return res
        gamma = (gamma * inv_gm) % p
    res["errors"].append("bsgs_bound_exceeded")
    return res


def recover_lcg_params(outputs: list[int], m: int | None = None) -> dict[str, Any]:
    """Recover LCG parameters (m, a, c) from consecutive outputs s_{i+1} = (a*s_i + c) mod m."""
    res = _make_result("lcg_recovery")
    if len(outputs) < (3 if m else 5):
        res["errors"].append("insufficient_lcg_outputs")
        return res
    seq = [int(v) for v in outputs]
    mod = int(m) if m else 0
    if not mod:
        diffs = [seq[i + 1] - seq[i] for i in range(len(seq) - 1)]
        zeroes = [abs(diffs[i + 2] * diffs[i] - diffs[i + 1] * diffs[i + 1]) for i in range(len(diffs) - 2)]
        mod = 0
        for z in zeroes:
            mod = math.gcd(mod, z)
        if mod <= max(seq):
            res["errors"].append("failed_to_recover_valid_modulus")
            return res
    d0 = (seq[1] - seq[0]) % mod
    d1 = (seq[2] - seq[1]) % mod
    g = math.gcd(d0, mod)
    if d1 % g != 0:
        res["errors"].append("no_modular_multiplier")
        return res
    mod_r = mod // g
    a_base = ((d1 // g) * pow(d0 // g, -1, mod_r)) % mod_r
    for k in range(min(g, 16)):
        a = a_base + k * mod_r
        c = (seq[1] - a * seq[0]) % mod
        if all((a * seq[i] + c) % mod == seq[i + 1] % mod for i in range(len(seq) - 1)):
            nxt = (a * seq[-1] + c) % mod
            res["ok"] = True
            res["observations"].append({"m": mod, "a": a, "c": c, "next_output": nxt})
            return res
    res["errors"].append("lcg_verification_failed")
    return res


def decode_base58(text: str) -> bytes | None:
    s = text.strip()
    if not s or any(ch not in _BASE58_MAP for ch in s):
        return None
    n = 0
    for ch in s:
        n = n * 58 + _BASE58_MAP[ch]
    pad_zeros = len(s) - len(s.lstrip("1"))
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big") if n > 0 else b""
    return (b"\x00" * pad_zeros) + raw


def decode_baconian(text: str) -> list[str]:
    """Decode Baconian cipher from A/B or 0/1 5-bit groups (both 24- and 26-letter alphabets)."""
    cleaned = text.strip().upper()
    if set(cleaned.replace(" ", "").replace("\n", "")).issubset({"0", "1"}):
        cleaned = cleaned.replace("0", "A").replace("1", "B")
    letters = "".join(ch for ch in cleaned if ch in ("A", "B"))
    if len(letters) < 10 or len(letters) % 5 != 0:
        return []
    groups = [letters[i : i + 5] for i in range(0, len(letters), 5)]
    outs: list[str] = []
    for tbl in (_BACON_26, _BACON_24):
        if all(g in tbl for g in groups):
            outs.append("".join(tbl[g] for g in groups))
    return list(dict.fromkeys(outs))


def decode_polybius(text: str) -> str | None:
    """Decode 5x5 Polybius square digit pairs (1-5, I/J combined)."""
    digits = re.sub(r"[^1-5]", "", text)
    if len(digits) < 6 or len(digits) % 2 != 0:
        return None
    # Reject general numeric text that has digits outside 1-5
    if re.search(r"[06-9A-Za-z]", re.sub(r"\s+", "", text)):
        return None
    chars = []
    for i in range(0, len(digits), 2):
        r, c = int(digits[i]) - 1, int(digits[i + 1]) - 1
        chars.append(_POLYBIUS_GRID[r * 5 + c])
    return "".join(chars)


def decrypt_affine(text: str) -> list[tuple[int, int, str]]:
    """Brute-force all 312 Affine cipher keys (a, b) mod 26, returning top scored plaintexts."""
    if not text or sum(1 for c in text if c.isalpha()) < 6:
        return []
    scored: list[tuple[float, int, int, str]] = []
    coprimes = [a for a in range(1, 26) if math.gcd(a, 26) == 1]
    for a in coprimes:
        inv_a = pow(a, -1, 26)
        for b in range(26):
            out = []
            for ch in text:
                if "a" <= ch <= "z":
                    out.append(chr(((inv_a * (ord(ch) - 97 - b)) % 26) + 97))
                elif "A" <= ch <= "Z":
                    out.append(chr(((inv_a * (ord(ch) - 65 - b)) % 26) + 65))
                else:
                    out.append(ch)
            cand = "".join(out)
            scored.append((_english_score(cand), a, b, cand))
    scored.sort(key=lambda x: -x[0])
    return [(a, b, s) for sc, a, b, s in scored[:5] if sc > 2.5 or _has_flag_like(s)]


def decrypt_columnar_transposition(text: str, key_order: list[int] | None = None, max_cols: int = 6) -> list[tuple[tuple[int, ...], str]]:
    """Decrypt columnar transposition using known key_order or bounded small-width sweep."""
    import itertools

    s = text.rstrip("\r\n")
    n = len(s)
    if n < 6:
        return []
    results: list[tuple[float, tuple[int, ...], str]] = []

    def _apply(order: tuple[int, ...]) -> str:
        cols = len(order)
        rows = math.ceil(n / cols)
        full_cols = n % cols or cols
        grid = [""] * cols
        pos = 0
        for rank in order:
            col_len = rows if rank < full_cols else rows - 1
            grid[rank] = s[pos : pos + col_len]
            pos += col_len
        out = []
        for r in range(rows):
            for c in range(cols):
                if r < len(grid[c]):
                    out.append(grid[c][r])
        return "".join(out)

    if key_order is not None:
        pt = _apply(tuple(key_order))
        return [(tuple(key_order), pt)]

    for width in range(2, min(max_cols, n) + 1):
        for perm in itertools.permutations(range(width)):
            pt = _apply(perm)
            sc = _english_score(pt)
            if _has_flag_like(pt) or sc > 4.5:
                results.append((sc, perm, pt))
    results.sort(key=lambda x: -x[0])
    return [(perm, pt) for _, perm, pt in results[:5]]


def analyze_crypto_artifacts(texts: list[str], raw_items: list[tuple[str, bytes]] | None = None) -> dict[str, Any]:
    """Run unified deterministic crypto/math analyzers across texts and raw payloads."""
    res = _make_result("crypto_suite_extended")
    ciphers: list[tuple[str, bytes]] = list(raw_items or [])
    for idx, txt in enumerate(texts[:20]):
        if not txt:
            continue
        for hx in re.findall(r"\b(?:[0-9a-fA-F]{2}){12,512}\b", txt)[:6]:
            try:
                ciphers.append((f"text_{idx}:hex", bytes.fromhex(hx)))
            except Exception:
                pass
        for b64 in re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", txt)[:6]:
            try:
                raw_b = base64.b64decode(b64)
                if len(raw_b) >= 16:
                    ciphers.append((f"text_{idx}:b64", raw_b))
            except Exception:
                pass

        # Base58 tokens
        for tok in re.findall(r"\b[1-9A-HJ-NP-Za-km-z]{12,160}\b", txt)[:6]:
            dec = decode_base58(tok)
            if dec:
                try:
                    dt = dec.decode("utf-8", errors="strict")
                    if _is_printable(dt, 0.92) and (_has_flag_like(dt) or len(dt) >= 8):
                        res["blobs"].append((f"text_{idx} [base58]", "crypto_base58", dt))
                except Exception:
                    pass

        # Baconian
        for bc in decode_baconian(txt):
            res["blobs"].append((f"text_{idx} [baconian]", "crypto_baconian", bc))

        # Polybius
        pb = decode_polybius(txt)
        if pb:
            res["blobs"].append((f"text_{idx} [polybius]", "crypto_polybius", pb))

        # Affine (keep only flag-like hits automatically to avoid noise)
        for a, b, pt in decrypt_affine(txt[:512]):
            if _has_flag_like(pt):
                res["blobs"].append((f"text_{idx} [affine a={a} b={b}]", "crypto_affine", pt))

        # LCG numeric list recovery
        nums = [int(x) for x in re.findall(r"\b\d{3,30}\b", txt)]
        if 5 <= len(nums) <= 12 and any(k in txt.lower() for k in ("lcg", "state", "seed", "next")):
            m_match = re.search(r"\bm\s*[:=]\s*(\d+)", txt, re.I)
            lcg_r = recover_lcg_params(nums[:6], m=int(m_match.group(1)) if m_match else None)
            if lcg_r["ok"]:
                res["observations"].extend(lcg_r["observations"])
                res["blobs"].append((f"text_{idx} [lcg]", "crypto_lcg_recovery", json.dumps(lcg_r["observations"][0])))

    aes_r = analyze_aes_with_companion_keys(ciphers, texts)
    res["observations"].extend(aes_r["observations"])
    res["blobs"].extend(aes_r["blobs"])
    res["ok"] = bool(res["blobs"] or res["observations"])
    return res


# ==============================================================================
# 2. REVERSE ENGINEERING & BINARY / PWN STATIC ANALYZERS (ZERO EXECUTION)
# ==============================================================================

def _parse_elf_sections_pure(raw: bytes) -> dict[str, Any]:
    if not raw.startswith(b"\x7fELF") or len(raw) < 64:
        return {}
    is_64 = raw[4] == 2
    end = "<" if raw[5] == 1 else ">"
    e_machine = struct.unpack(end + "H", raw[18:20])[0]
    if is_64:
        e_shoff = struct.unpack(end + "Q", raw[40:48])[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack(end + "HHH", raw[58:64])
    else:
        e_shoff = struct.unpack(end + "I", raw[32:36])[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack(end + "HHH", raw[46:52])
    if e_shoff == 0 or e_shnum == 0 or e_shoff + e_shentsize * e_shnum > len(raw):
        return {"is_64": is_64, "endian": end, "e_machine": e_machine, "sections": {}}

    def _sh_entry(idx: int) -> tuple[int, int, int, int]:
        off = e_shoff + idx * e_shentsize
        if is_64:
            sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack(end + "IIQQQQ", raw[off : off + 40])
        else:
            sh_name, _sh_type, _sh_flags, sh_addr, sh_offset, sh_size = struct.unpack(end + "IIIIII", raw[off : off + 24])
        return sh_name, sh_addr, sh_offset, sh_size

    str_meta = _sh_entry(e_shstrndx) if e_shstrndx < e_shnum else None
    strtab = raw[str_meta[2] : str_meta[2] + str_meta[3]] if str_meta else b""
    sections: dict[str, dict[str, Any]] = {}
    for i in range(min(e_shnum, 128)):
        sh_name, sh_addr, sh_offset, sh_size = _sh_entry(i)
        name_end = strtab.find(b"\x00", sh_name)
        name = strtab[sh_name:name_end].decode("ascii", errors="ignore") if name_end != -1 else f"sec_{i}"
        if sh_offset + sh_size <= len(raw):
            sections[name] = {"addr": sh_addr, "offset": sh_offset, "size": sh_size, "data": raw[sh_offset : sh_offset + sh_size]}
    return {"is_64": is_64, "endian": end, "e_machine": e_machine, "sections": sections}


def analyze_elf_capstone_xor(raw: bytes, source_name: str = "elf") -> dict[str, Any]:
    """Static Capstone disassembly of ELF .text recovering immediate byte arrays & XOR/add/sub constants."""
    res = _make_result("elf_capstone_static_xor")
    if not _HAS_CAPSTONE:
        res["errors"].append("capstone library unavailable")
        return res
    parsed = _parse_elf_sections_pure(raw)
    if not parsed:
        res["errors"].append("not_an_elf_binary")
        return res
    sections = parsed.get("sections") or {}
    text_sec = sections.get(".text")
    if not text_sec:
        res["errors"].append("missing_text_section")
        return res

    e_mach = parsed["e_machine"]
    mode_le = _capstone.CS_MODE_LITTLE_ENDIAN if parsed["endian"] == "<" else _capstone.CS_MODE_BIG_ENDIAN
    if e_mach == 62:
        md = _capstone.Cs(_capstone.CS_ARCH_X86, _capstone.CS_MODE_64)
    elif e_mach == 3:
        md = _capstone.Cs(_capstone.CS_ARCH_X86, _capstone.CS_MODE_32)
    elif e_mach == 183:
        md = _capstone.Cs(_capstone.CS_ARCH_ARM64, mode_le)
    elif e_mach == 40:
        md = _capstone.Cs(_capstone.CS_ARCH_ARM, _capstone.CS_MODE_ARM | mode_le)
    else:
        res["errors"].append(f"unsupported_elf_arch:{e_mach}")
        return res

    imm_bytes: list[int] = []
    xor_keys: list[int] = []
    add_sub_keys: list[int] = []
    dis_preview: list[str] = []
    for insn in list(md.disasm(text_sec["data"][:65536], text_sec["addr"]))[:4000]:
        if len(dis_preview) < 80:
            dis_preview.append(f"0x{insn.address:x}: {insn.mnemonic} {insn.op_str}")
        mnem = insn.mnemonic.lower()
        ops = insn.op_str.lower()
        if mnem == "mov" and ", " in ops:
            rhs = ops.split(", ", 1)[1].strip()
            if re.fullmatch(r"0x[0-9a-f]{1,2}|\d{1,3}", rhs):
                val = int(rhs, 0)
                if 0 < val <= 0xFF:
                    imm_bytes.append(val)
        elif mnem in ("xor", "eor") and ", " in ops:
            rhs = ops.split(", ", 1)[1].strip()
            if re.fullmatch(r"0x[0-9a-f]{1,2}|\d{1,3}", rhs):
                val = int(rhs, 0)
                if 0 < val <= 0xFF and val not in xor_keys:
                    xor_keys.append(val)
        elif mnem in ("add", "sub") and ", " in ops:
            rhs = ops.split(", ", 1)[1].strip()
            if re.fullmatch(r"0x[0-9a-f]{1,2}|\d{1,3}", rhs):
                val = int(rhs, 0)
                if 0 < val <= 0x7F:
                    add_sub_keys.append(val if mnem == "sub" else -val)

    res["observations"].append({
        "xor_keys_found": xor_keys[:16],
        "add_sub_keys_found": add_sub_keys[:16],
        "imm_byte_count": len(imm_bytes),
        "disasm_preview_lines": len(dis_preview),
    })

    # Apply discovered XOR/add/sub keys to immediate mov byte arrays & .rodata
    rodata = (sections.get(".rodata") or {}).get("data") or b""
    targets: list[tuple[str, bytes]] = []
    if len(imm_bytes) >= 6:
        targets.append(("mov_imm_bytes", bytes(imm_bytes[:256])))
    if rodata:
        targets.append((".rodata", rodata[:16384]))

    for tgt_name, buf in targets:
        plain_runs = [m.decode("ascii", errors="ignore") for m in _ASCII_RUN_PAT.findall(buf)]
        for pr in plain_runs:
            if _has_flag_like(pr):
                res["blobs"].append((f"{source_name} [{tgt_name}]", "re_capstone_plain", pr))
        for k in xor_keys[:12]:
            xbuf = bytes(b ^ k for b in buf)
            for m in _ASCII_RUN_PAT.findall(xbuf):
                s = m.decode("ascii", errors="ignore")
                if _has_flag_like(s):
                    res["blobs"].append((f"{source_name} [{tgt_name}^0x{k:02x}]", "re_capstone_xor_recover", s))
        for delta in add_sub_keys[:12]:
            sbuf = bytes((b + delta) & 0xFF for b in buf)
            for m in _ASCII_RUN_PAT.findall(sbuf):
                s = m.decode("ascii", errors="ignore")
                if _has_flag_like(s):
                    res["blobs"].append((f"{source_name} [{tgt_name}{delta:+d}]", "re_capstone_shift_recover", s))
    res["ok"] = bool(res["blobs"] or dis_preview)
    return res


def _read_uleb128(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while pos < len(buf):
        byte = buf[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not (byte & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            break
    return result, pos


def parse_wasm_module(raw: bytes, source_name: str = "module.wasm") -> dict[str, Any]:
    """Parse WebAssembly binary LEB128 sections, exports, and data segments (static only)."""
    res = _make_result("wasm_module_parser")
    if len(raw) < 8 or raw[:4] != b"\x00asm":
        res["errors"].append("not_a_wasm_module")
        return res
    version = struct.unpack("<I", raw[4:8])[0]
    pos = 8
    sections_info: list[dict[str, Any]] = []
    while pos < len(raw):
        sec_id = raw[pos]
        pos += 1
        sec_size, pos = _read_uleb128(raw, pos)
        sec_end = min(len(raw), pos + sec_size)
        sec_data = raw[pos:sec_end]
        sections_info.append({"id": sec_id, "size": sec_size})
        if sec_id == 11:  # Data section
            for m in _ASCII_RUN_PAT.findall(sec_data):
                s = m.decode("ascii", errors="ignore")
                res["blobs"].append((f"{source_name} [wasm_data]", "re_wasm_data_segment", s))
            for pref in (b"CTF{", b"FLAG{", b"flag{"):
                for k in range(1, 256):
                    enc_p = bytes(b ^ k for b in pref)
                    idx = sec_data.find(enc_p)
                    if idx != -1:
                        dec = bytes(b ^ k for b in sec_data[idx : idx + 128]).split(b"\x00", 1)[0]
                        txt = dec.decode("ascii", errors="ignore")
                        if _has_flag_like(txt):
                            res["blobs"].append((f"{source_name} [wasm_data^0x{k:02x}]", "re_wasm_data_xor", txt))
                            break
        elif sec_id in (7, 0):  # Export or Custom section
            for m in _ASCII_RUN_PAT.findall(sec_data):
                s = m.decode("ascii", errors="ignore")
                if _has_flag_like(s) or sec_id == 0:
                    res["blobs"].append((f"{source_name} [wasm_sec_{sec_id}]", "re_wasm_section", s))
        pos = sec_end
    res["observations"].append({"version": version, "sections": sections_info})
    res["ok"] = True
    return res


def parse_java_class(raw: bytes, source_name: str = "Main.class") -> dict[str, Any]:
    """Parse Java .class (0xCAFEBABE) header & constant pool statically."""
    res = _make_result("java_class_constant_pool")
    if len(raw) < 10 or raw[:4] != b"\xca\xfe\xba\xbe":
        res["errors"].append("not_a_java_class")
        return res
    minor, major, cp_count = struct.unpack(">HHH", raw[4:10])
    pos = 10
    utf8_consts: list[str] = []
    idx = 1
    while idx < cp_count and pos < len(raw):
        tag = raw[pos]
        pos += 1
        if tag == 1:  # Utf8
            ln = struct.unpack(">H", raw[pos : pos + 2])[0]
            pos += 2
            val = raw[pos : pos + ln].decode("utf-8", errors="ignore")
            pos += ln
            utf8_consts.append(val)
        elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
            pos += 4
        elif tag in (5, 6):
            pos += 8
            idx += 1  # Long/Double occupy 2 slots
        elif tag in (7, 8, 16, 19, 20):
            pos += 2
        elif tag == 15:
            pos += 3
        else:
            res["errors"].append(f"unknown_cp_tag:{tag}")
            break
        idx += 1

    res["observations"].append({"major": major, "minor": minor, "cp_count": cp_count, "utf8_count": len(utf8_consts)})
    joined = "\n".join(s for s in utf8_consts if s)
    if joined:
        res["blobs"].append((f"{source_name} [constant_pool]", "re_java_constant_pool", joined[:12000]))
    res["ok"] = True
    return res


def analyze_apk_or_dex(raw: bytes, source_name: str = "app") -> dict[str, Any]:
    """Static inspector for Android DEX string tables and APK ZIP/manifest/strings.xml."""
    res = _make_result("android_apk_dex_parser")

    def _parse_dex_bytes(dex: bytes, label: str) -> None:
        if len(dex) < 0x70 or not dex.startswith(b"dex\n"):
            return
        string_ids_size, string_ids_off = struct.unpack("<II", dex[0x38:0x40])
        strings: list[str] = []
        for i in range(min(string_ids_size, 5000)):
            ptr_off = string_ids_off + i * 4
            if ptr_off + 4 > len(dex):
                break
            str_data_off = struct.unpack("<I", dex[ptr_off : ptr_off + 4])[0]
            if str_data_off >= len(dex):
                continue
            _utf16_len, p = _read_uleb128(dex, str_data_off)
            end = dex.find(b"\x00", p)
            if end != -1:
                strings.append(dex[p:end].decode("utf-8", errors="ignore"))
        res["observations"].append({"dex": label, "string_count": len(strings)})
        interesting = [s for s in strings if len(s) >= 4]
        if interesting:
            res["blobs"].append((f"{label} [dex_strings]", "re_dex_strings", "\n".join(interesting)[:12000]))

    if raw.startswith(b"dex\n"):
        _parse_dex_bytes(raw, source_name)
        res["ok"] = bool(res["observations"])
        return res

    if raw.startswith(b"PK\x03\x04"):
        try:
            with zipfile.ZipFile(io.BytesIO(raw)) as zf:
                names = zf.namelist()[:200]
                if "AndroidManifest.xml" in names:
                    m_raw = zf.read("AndroidManifest.xml")[:262144]
                    ascii_m = "\n".join(m.decode("ascii", errors="ignore") for m in _ASCII_RUN_PAT.findall(m_raw))
                    utf16_m = "\n".join(
                        m.decode("utf-16le", errors="ignore")
                        for m in re.findall(rb"(?:[\x20-\x7e]\x00){5,}", m_raw)
                    )
                    combined = "\n".join(p for p in (ascii_m, utf16_m) if p)
                    if combined:
                        res["blobs"].append((f"{source_name}!AndroidManifest.xml", "re_apk_manifest", combined[:8000]))
                for nm in names:
                    if nm.endswith(".dex"):
                        _parse_dex_bytes(zf.read(nm), f"{source_name}!{nm}")
                    elif nm.endswith("strings.xml"):
                        s_raw = zf.read(nm)[:131072].decode("utf-8", errors="ignore")
                        res["blobs"].append((f"{source_name}!{nm}", "re_apk_strings_xml", s_raw[:8000]))
            res["ok"] = bool(res["blobs"] or res["observations"])
        except Exception as exc:
            res["errors"].append(str(exc)[:180])
    return res


def analyze_pyc_bytecode(raw: bytes, source_name: str = "module.pyc") -> dict[str, Any]:
    """Safely inspect Python .pyc code-object constants and disassembly recursively (zero exec)."""
    res = _make_result("pyc_bytecode_inspector")
    code_obj = None
    used_hdr = 0
    for hdr_size in (16, 12, 8):
        if len(raw) <= hdr_size:
            continue
        try:
            cand = marshal.loads(raw[hdr_size:])
            if hasattr(cand, "co_consts") and hasattr(cand, "co_code"):
                code_obj = cand
                used_hdr = hdr_size
                break
        except Exception:
            continue
    if code_obj is None:
        res["errors"].append("failed_to_unmarshal_pyc_code_object")
        return res

    consts_out: list[str] = []
    dis_buf = io.StringIO()

    def _walk(co: Any, depth: int = 0) -> None:
        if depth > 6 or len(consts_out) > 500:
            return
        dis_buf.write(f"=== code:{getattr(co, 'co_name', '?')} ===\n")
        dis.dis(co, file=dis_buf)
        for c in getattr(co, "co_consts", ()):
            if hasattr(c, "co_consts"):
                _walk(c, depth + 1)
            elif isinstance(c, (str, bytes, int, tuple, frozenset)):
                consts_out.append(repr(c))

    _walk(code_obj)
    res["observations"].append({"header_bytes": used_hdr, "const_count": len(consts_out), "name": getattr(code_obj, "co_name", "")})
    res["blobs"].append((f"{source_name} [pyc_consts]", "re_pyc_consts", "\n".join(consts_out)[:12000]))
    res["blobs"].append((f"{source_name} [pyc_disasm]", "re_pyc_disasm", dis_buf.getvalue()[:12000]))
    res["ok"] = True
    return res


def _cyclic_pattern(length: int = 20000, n: int = 4) -> bytes:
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


def analyze_crash_dump_and_cyclic(text: str, max_len: int = 20000) -> dict[str, Any]:
    """Static register/crash dump parser & De Bruijn cyclic offset lookup (no target execution)."""
    res = _make_result("elf_crash_cyclic_analyzer")
    regs: dict[str, str] = {}
    for rm in re.finditer(r"\b(RIP|EIP|RSP|ESP|RBP|EBP|RAX|RBX|RCX|RDX|RSI|RDI|PC|LR|SP)\s*[:=]\s*(0x[0-9a-fA-F]{4,16})\b", text, re.I):
        regs[rm.group(1).upper()] = rm.group(2)
    pat = _cyclic_pattern(max_len, n=4)
    offsets: list[dict[str, Any]] = []
    for rname, hval in regs.items():
        val = int(hval, 16)
        blen = max(4, (val.bit_length() + 7) // 8)
        for mode, needle in (("little", val.to_bytes(blen, "little")[:4]), ("big", val.to_bytes(blen, "big")[-4:])):
            if len(needle) == 4 and all(97 <= b <= 122 for b in needle):
                idx = pat.find(needle)
                if idx != -1:
                    offsets.append({"register": rname, "value": hval, "endian": mode, "offset": idx, "ascii": needle.decode("ascii")})
    res["observations"].append({"registers": regs, "cyclic_offsets": offsets})
    if offsets:
        res["blobs"].append(("crash_dump [cyclic]", "pwn_cyclic_offset", json.dumps(offsets)))
    res["ok"] = bool(regs or offsets)
    return res


def analyze_re_artifact(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return _make_result("re_artifact_dispatcher")
    raw = path.read_bytes()
    ext = path.suffix.lower()
    if raw.startswith(b"\x00asm") or ext == ".wasm":
        return parse_wasm_module(raw, path.name)
    if raw.startswith(b"\xca\xfe\xba\xbe") or ext == ".class":
        return parse_java_class(raw, path.name)
    if raw.startswith(b"dex\n") or ext in (".dex", ".apk"):
        return analyze_apk_or_dex(raw, path.name)
    if ext == ".pyc":
        return analyze_pyc_bytecode(raw, path.name)
    if raw.startswith(b"\x7fELF"):
        return analyze_elf_capstone_xor(raw, path.name)
    return _make_result("re_artifact_dispatcher")


# ==============================================================================
# 3. FORENSICS & STEGANOGRAPHY ANALYZERS
# ==============================================================================

def carve_sqlite_and_wal(db_path: Path) -> dict[str, Any]:
    """Read-only SQLite table dump + raw freelist/unallocated page & -wal deleted-record carver."""
    res = _make_result("sqlite_wal_freelist_carver")
    if not db_path.is_file():
        res["errors"].append("db_file_missing")
        return res
    raw_db = db_path.read_bytes()
    if raw_db.startswith(b"SQLite format 3\x00"):
        try:
            conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
            cur = conn.cursor()
            tables = [r[0] for r in cur.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
            lines = [f"tables: {', '.join(tables)}"]
            for t in tables[:20]:
                try:
                    for row in cur.execute(f'SELECT * FROM "{t}" LIMIT 50').fetchall():
                        lines.append(f"{t}: {row}")
                except Exception:
                    pass
            conn.close()
            res["observations"].append({"tables": tables})
            res["blobs"].append((f"{db_path.name} [sqlite_tables]", "forensics_sqlite_tables", "\n".join(lines)[:12000]))
        except Exception as exc:
            res["errors"].append(str(exc)[:180])

    # Raw byte carve across main DB (catches deleted/freelist records!)
    db_runs = [m.decode("ascii", errors="ignore") for m in _ASCII_RUN_PAT.findall(raw_db[:2_000_000])]
    flag_runs = [s for s in db_runs if _has_flag_like(s)]
    if flag_runs:
        res["blobs"].append((f"{db_path.name} [sqlite_raw_carve]", "forensics_sqlite_freelist", "\n".join(dict.fromkeys(flag_runs))[:8000]))

    # Companion -wal file carving (SQLite WAL magic 0x377f0682 or 0x377f0683)
    if raw_db[:4] in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83") or db_path.suffix.lower() == ".wal" or db_path.name.lower().endswith("-wal"):
        wal_runs = [m.decode("ascii", errors="ignore") for m in _ASCII_RUN_PAT.findall(raw_db[:2_000_000])]
        res["observations"].append({"wal_present": True, "wal_valid_magic": raw_db[:4] in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83"), "wal_size": len(raw_db)})
        if wal_runs:
            res["blobs"].append((f"{db_path.name} [sqlite_wal]", "forensics_sqlite_wal_carve", "\n".join(wal_runs)[:12000]))
    wal_path = Path(str(db_path) + "-wal")
    if wal_path.is_file():
        wal_raw = wal_path.read_bytes()
        wal_magic = wal_raw[:4] in (b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83")
        wal_runs = [m.decode("ascii", errors="ignore") for m in _ASCII_RUN_PAT.findall(wal_raw[:2_000_000])]
        res["observations"].append({"wal_present": True, "wal_valid_magic": wal_magic, "wal_size": len(wal_raw)})
        if wal_runs:
            res["blobs"].append((f"{wal_path.name} [sqlite_wal]", "forensics_sqlite_wal_carve", "\n".join(wal_runs)[:12000]))

    res["ok"] = bool(res["blobs"] or res["observations"])
    return res


def scan_git_repository(target_path: Path) -> dict[str, Any]:
    """Pure-Python .git loose-object (zlib), ref, and reflog scanner (no subprocess required)."""
    res = _make_result("git_loose_object_scanner")
    git_dir = target_path if target_path.name == ".git" else (target_path / ".git")
    if not git_dir.is_dir():
        res["errors"].append("git_dir_not_found")
        return res

    objects_scanned = 0
    reflogs: list[str] = []
    # Reflogs & refs
    logs_dir = git_dir / "logs"
    if logs_dir.is_dir():
        for lp in sorted(logs_dir.rglob("*"))[:40]:
            if lp.is_file() and lp.stat().st_size <= 262144:
                txt = lp.read_text(encoding="utf-8", errors="ignore")
                reflogs.append(f"[{lp.relative_to(git_dir)}]\n{txt}")
    if reflogs:
        res["blobs"].append((".git/logs [reflog]", "forensics_git_reflog", "\n".join(reflogs)[:12000]))

    # Loose objects (.git/objects/xx/yyyy...)
    obj_dir = git_dir / "objects"
    if obj_dir.is_dir():
        for sub in sorted(obj_dir.iterdir()):
            if not sub.is_dir() or len(sub.name) != 2 or not re.fullmatch(r"[0-9a-f]{2}", sub.name):
                continue
            for obj_f in sorted(sub.iterdir())[:80]:
                if not obj_f.is_file() or obj_f.stat().st_size > 524288:
                    continue
                try:
                    decompressed = zlib.decompress(obj_f.read_bytes())
                    nul = decompressed.find(b"\x00")
                    if nul == -1:
                        continue
                    hdr = decompressed[:nul].decode("ascii", errors="ignore")
                    body = decompressed[nul + 1 :].decode("utf-8", errors="ignore")
                    objects_scanned += 1
                    obj_type = hdr.split(" ", 1)[0]
                    sha = sub.name + obj_f.name
                    if obj_type in ("blob", "commit", "tag") and body.strip():
                        res["blobs"].append((f".git/objects/{sha[:10]} [{obj_type}]", f"forensics_git_{obj_type}", body[:6000]))
                except Exception:
                    continue

    res["observations"].append({"objects_scanned": objects_scanned, "reflog_files": len(reflogs)})
    res["ok"] = bool(res["blobs"])
    return res


def carve_raw_disk_magic(raw: bytes, source_name: str = "disk.img") -> dict[str, Any]:
    """Scan raw/FAT image bytes for embedded magic signatures (ZIP/PNG/JPEG/PDF/GZIP/ELF)."""
    res = _make_result("raw_disk_magic_carver")
    found: list[dict[str, Any]] = []
    for label, magic in _MAGIC_CARVE_SIGS:
        start = 0
        hits = 0
        while hits < 8:
            idx = raw.find(magic, start)
            if idx == -1:
                break
            found.append({"type": label, "offset": idx})
            if label == "GZIP":
                try:
                    gtxt = gzip.decompress(raw[idx : idx + 262144]).decode("utf-8", errors="ignore")
                    if gtxt.strip():
                        res["blobs"].append((f"{source_name} [gzip@{idx}]", "forensics_carve_gzip", gtxt[:6000]))
                except Exception:
                    pass
            elif label == "ZIP":
                try:
                    with zipfile.ZipFile(io.BytesIO(raw[idx:])) as zf:
                        for info in zf.infolist()[:10]:
                            if not info.is_dir() and info.file_size <= 131072:
                                ztxt = zf.read(info).decode("utf-8", errors="ignore")
                                if ztxt.strip():
                                    res["blobs"].append((f"{source_name} [zip@{idx}:{info.filename}]", "forensics_carve_zip", ztxt[:6000]))
                except Exception:
                    pass
            elif label == "PDF":
                pdf_r = inspect_pdf_deep(raw[idx : idx + 262144], f"{source_name}@pdf:{idx}")
                res["blobs"].extend(pdf_r["blobs"][:6])
            hits += 1
            start = idx + len(magic)
    res["observations"].append({"carved_signatures": found})
    res["ok"] = bool(found)
    return res


def inspect_ooxml_or_zip_metadata(raw: bytes, source_name: str = "archive.zip") -> dict[str, Any]:
    """Extract OOXML (DOCX/XLSX/PPTX) core/app metadata, ZIP comments & hidden XML comments."""
    res = _make_result("ooxml_zip_metadata_inspector")
    try:
        with zipfile.ZipFile(io.BytesIO(raw)) as zf:
            meta: dict[str, Any] = {"entries": zf.namelist()[:60]}
            if zf.comment:
                cmt = zf.comment.decode("utf-8", errors="ignore")
                meta["archive_comment"] = cmt[:500]
                res["blobs"].append((f"{source_name} [zip_comment]", "forensics_zip_comment", cmt[:4000]))
            for info in zf.infolist()[:40]:
                if info.comment:
                    ic = info.comment.decode("utf-8", errors="ignore")
                    res["blobs"].append((f"{source_name}!{info.filename} [comment]", "forensics_zip_entry_comment", ic[:2000]))
                if info.is_dir() or info.file_size > 262144:
                    continue
                if info.filename.endswith(".xml") or info.filename.startswith("docProps/"):
                    xml_txt = zf.read(info).decode("utf-8", errors="ignore")
                    for cm in re.findall(r"<!--([\s\S]*?)-->", xml_txt):
                        if cm.strip():
                            res["blobs"].append((f"{source_name}!{info.filename} [xml_comment]", "forensics_ooxml_comment", cm.strip()[:4000]))
                    stripped = re.sub(r"<[^>]+>", " ", xml_txt)
                    stripped = re.sub(r"\s+", " ", stripped).strip()
                    if stripped:
                        res["blobs"].append((f"{source_name}!{info.filename}", "forensics_ooxml_text", stripped[:6000]))
            res["observations"].append(meta)
            res["ok"] = True
    except Exception as exc:
        res["errors"].append(str(exc)[:180])
    return res


def inspect_pdf_deep(raw: bytes, source_name: str = "doc.pdf") -> dict[str, Any]:
    """Extract PDF metadata, /JavaScript actions, and FlateDecode decompressed streams."""
    res = _make_result("pdf_deep_inspector")
    if not raw.startswith(b"%PDF-"):
        res["errors"].append("not_a_pdf")
        return res
    meta: dict[str, Any] = {}
    if _HAS_PYPDF:
        try:
            reader = _PdfReader(io.BytesIO(raw))
            if reader.metadata:
                for k, v in reader.metadata.items():
                    meta[str(k)] = str(v)[:300]
            for pi, page in enumerate(reader.pages[:10]):
                ptxt = page.extract_text() or ""
                if ptxt.strip():
                    res["blobs"].append((f"{source_name} [page_{pi}]", "forensics_pdf_text", ptxt[:6000]))
        except Exception as exc:
            res["errors"].append(f"pypdf:{str(exc)[:120]}")

    raw_txt = raw.decode("latin-1", errors="ignore")
    for jm in re.finditer(r"/(?:JavaScript|JS)\s*\(([^)]{1,4000})\)", raw_txt, re.S):
        res["blobs"].append((f"{source_name} [pdf_js]", "forensics_pdf_javascript", jm.group(1)))
        meta["has_javascript"] = True
    for idx, sm in enumerate(re.finditer(rb"stream\r?\n(.*?)\r?\nendstream", raw, re.S)):
        if idx >= 30:
            break
        payload = sm.group(1)
        try:
            dec = zlib.decompress(payload).decode("utf-8", errors="ignore")
            if dec.strip():
                res["blobs"].append((f"{source_name} [flate_{idx}]", "forensics_pdf_flatedecode", dec[:6000]))
        except Exception:
            pass
    res["observations"].append({"metadata": meta})
    res["ok"] = bool(res["blobs"] or meta)
    return res


def inspect_png_ihdr_and_lsb(raw: bytes, source_name: str = "image.png") -> dict[str, Any]:
    """Check PNG IHDR CRC/height-mismatch, parse chunks & extract bit-plane LSB text."""
    res = _make_result("png_ihdr_lsb_inspector")
    if len(raw) < 33 or not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        res["errors"].append("not_a_png")
        return res

    # IHDR chunk check (bytes 8..33)
    ihdr_len = struct.unpack(">I", raw[8:12])[0]
    ihdr_type = raw[12:16]
    ihdr_data = raw[16 : 16 + ihdr_len]
    if ihdr_type == b"IHDR" and ihdr_len == 13 and len(raw) >= 16 + 13 + 4:
        stored_crc = struct.unpack(">I", raw[29:33])[0]
        calc_crc = zlib.crc32(ihdr_type + ihdr_data) & 0xFFFFFFFF
        width, height = struct.unpack(">II", ihdr_data[:8])
        obs: dict[str, Any] = {"width": width, "height": height, "ihdr_crc_valid": stored_crc == calc_crc}
        if stored_crc != calc_crc:
            # Attempt bounded height recovery matching stored IHDR CRC32
            for cand_h in range(1, min(height + 4096, 8192)):
                test_hdr = struct.pack(">II", width, cand_h) + ihdr_data[8:]
                if (zlib.crc32(b"IHDR" + test_hdr) & 0xFFFFFFFF) == stored_crc:
                    obs["height_mismatch_detected"] = True
                    obs["recovered_height"] = cand_h
                    res["blobs"].append(
                        (f"{source_name} [IHDR_height]", "stego_png_ihdr_mismatch", f"height_mismatch actual={height} crc_match={cand_h} width={width}")
                    )
                    break
        res["observations"].append(obs)

    # Chunk walk + trailing bytes
    pos = 8
    idat_parts: list[bytes] = []
    while pos + 12 <= len(raw):
        clen = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        cdata = raw[pos + 8 : pos + 8 + clen]
        pos += 12 + clen
        if ctype == b"IDAT":
            idat_parts.append(cdata)
        elif ctype in (b"tEXt", b"iTXt"):
            res["blobs"].append((f"{source_name} [{ctype.decode()}]", "stego_png_chunk", cdata.replace(b"\x00", b": ").decode("utf-8", errors="ignore")[:4000]))
        elif ctype == b"zTXt" and b"\x00" in cdata:
            try:
                k, rest = cdata.split(b"\x00", 1)
                res["blobs"].append((f"{source_name} [zTXt]", "stego_png_ztxt", f"{k.decode('latin1')}: {zlib.decompress(rest[1:]).decode('utf-8', errors='ignore')}"[:4000]))
            except Exception:
                pass
        elif ctype == b"IEND":
            if pos < len(raw):
                res["blobs"].append((f"{source_name} [EOF]", "stego_png_eof", raw[pos:].decode("utf-8", errors="ignore")[:4000]))
            break

    # Bit-plane LSB extraction via PIL (with graceful skip if corrupted/truncated)
    if _HAS_PIL:
        try:
            im = _PILImage.open(io.BytesIO(raw)).convert("RGB")
            px = im.tobytes()[:32768]
            for bit_plane in (0, 1):
                for order in ("msb", "lsb"):
                    chars = bytearray()
                    for i in range(0, min(len(px), 4096) - 7, 8):
                        val = 0
                        for j in range(8):
                            bit = (px[i + j] >> bit_plane) & 1
                            val = ((val << 1) | bit) if order == "msb" else (val | (bit << j))
                        if val == 0 and len(chars) >= 6:
                            break
                        if 32 <= val <= 126 or val in (9, 10, 13):
                            chars.append(val)
                        elif len(chars) >= 10:
                            break
                    txt = chars.decode("ascii", errors="ignore").strip()
                    if len(txt) >= 6 and _has_flag_like(txt):
                        res["blobs"].append((f"{source_name} [LSB_p{bit_plane}_{order}]", "stego_png_bitplane", txt[:2000]))
        except Exception:
            pass

    res["ok"] = bool(res["blobs"] or res["observations"])
    return res


def _goertzel_power(samples: list[float], sample_rate: int, target_freq: float) -> float:
    n = len(samples)
    if n == 0:
        return 0.0
    k = int(0.5 + (n * target_freq) / sample_rate)
    omega = (2.0 * math.pi * k) / n
    coeff = 2.0 * math.cos(omega)
    q1 = q2 = 0.0
    for s in samples:
        q0 = coeff * q1 - q2 + s
        q2 = q1
        q1 = q0
    return q1 * q1 + q2 * q2 - q1 * q2 * coeff


def analyze_wav_lsb_and_morse(raw: bytes, source_name: str = "audio.wav") -> dict[str, Any]:
    """Extract WAV PCM LSB strings and decode Morse-code tone bursts using windowed Goertzel power."""
    res = _make_result("wav_lsb_and_morse")
    try:
        with wave.open(io.BytesIO(raw), "rb") as wf:
            n_ch = wf.getnchannels()
            sw = wf.getsampwidth()
            sr = wf.getframerate()
            frames = wf.readframes(min(wf.getnframes(), sr * 30))
    except Exception as exc:
        res["errors"].append(str(exc)[:180])
        return res

    res["observations"].append({"channels": n_ch, "sample_width": sw, "sample_rate": sr, "bytes": len(frames)})

    # 1. PCM LSB extraction (1-bit across frame bytes)
    if sw in (1, 2):
        step = sw
        sample_lsbs = [(frames[i] & 1) for i in range(0, min(len(frames), 8192 * step), step)]
        chars = bytearray()
        for i in range(0, len(sample_lsbs) - 7, 8):
            v = 0
            for j in range(8):
                v = (v << 1) | sample_lsbs[i + j]
            if v == 0 and len(chars) >= 6:
                break
            if 32 <= v <= 126 or v in (9, 10, 13):
                chars.append(v)
            elif len(chars) >= 12:
                break
        lsb_txt = chars.decode("ascii", errors="ignore").strip()
        if len(lsb_txt) >= 6:
            res["blobs"].append((f"{source_name} [WAV_LSB]", "stego_wav_lsb", lsb_txt[:2000]))

    # 2. Goertzel/envelope Morse tone decoder (mono or first channel, 16-bit PCM)
    if sw == 2 and sr > 0 and len(frames) >= sr // 10:
        total_samples = len(frames) // (2 * n_ch)
        samples = [struct.unpack_from("<h", frames, i * 2 * n_ch)[0] / 32768.0 for i in range(min(total_samples, sr * 20))]
        win = max(1, int(sr * 0.015))  # 15 ms windows
        # Estimate dominant tone frequency using quick candidate Goertzel sweep on loudest window
        energies: list[float] = []
        max_e = 0.0
        max_w = 0
        for wi in range(0, len(samples) - win, win):
            seg = samples[wi : wi + win]
            e = sum(s * s for s in seg) / win
            energies.append(e)
            if e > max_e:
                max_e = e
                max_w = wi
        if max_e > 0.01:
            loud_seg = samples[max_w : max_w + win]
            best_freq = max((400, 550, 600, 700, 750, 800, 900, 1000, 1200), key=lambda f: _goertzel_power(loud_seg, sr, f))
            powers = [_goertzel_power(samples[wi : wi + win], sr, best_freq) for wi in range(0, len(samples) - win, win)]
            peak_p = max(powers) if powers else 0.0
            if peak_p > 0:
                thresh = peak_p * 0.25
                bits = [p >= thresh for p in powers]
                # Trim leading/trailing silence
                if any(bits):
                    first = bits.index(True)
                    last = len(bits) - 1 - bits[::-1].index(True)
                    runs: list[tuple[bool, int]] = []
                    cur_state = bits[first]
                    cur_len = 0
                    for b in bits[first : last + 1]:
                        if b == cur_state:
                            cur_len += 1
                        else:
                            runs.append((cur_state, cur_len))
                            cur_state = b
                            cur_len = 1
                    runs.append((cur_state, cur_len))
                    on_lens = sorted(ln for st, ln in runs if st)
                    if len(on_lens) >= 3:
                        unit = max(1, on_lens[0])
                        # Separate dot/dash cleanly using midpoint between min and max ON duration if bimodal
                        dot_dash_split = (min(on_lens) + max(on_lens)) / 2.0 if max(on_lens) >= min(on_lens) * 2.0 else unit * 2.0
                        morse_chars: list[str] = []
                        for st, ln in runs:
                            if st:
                                morse_chars.append("-" if ln >= dot_dash_split else ".")
                            else:
                                if ln >= max(dot_dash_split * 1.9, unit * 5.0):
                                    morse_chars.append(" / ")
                                elif ln >= max(dot_dash_split * 0.85, unit * 2.0):
                                    morse_chars.append(" ")
                        morse_str = "".join(morse_chars).strip()
                        words = []
                        for w in morse_str.split("/"):
                            dec_w = "".join(_MORSE_TABLE.get(sym, "") for sym in w.strip().split())
                            if dec_w:
                                words.append(dec_w)
                        decoded = " ".join(words)
                        if len(decoded) >= 3:
                            res["observations"].append({"morse_freq_hz": best_freq, "morse_raw": morse_str[:240], "decoded": decoded[:240]})
                            res["blobs"].append((f"{source_name} [morse@{best_freq}Hz]", "stego_wav_morse", decoded))

    res["ok"] = bool(res["blobs"] or res["observations"])
    return res


def analyze_forensics_or_stego_artifact(path: Path) -> dict[str, Any]:
    if path.is_dir():
        return scan_git_repository(path)
    if not path.is_file():
        return _make_result("forensics_stego_dispatcher")
    raw = path.read_bytes()
    ext = path.suffix.lower()
    if raw.startswith((b"SQLite format 3\x00", b"\x37\x7f\x06\x82", b"\x37\x7f\x06\x83")) or ext in (".db", ".sqlite", ".sqlite3", ".wal") or path.name.lower().endswith("-wal"):
        return carve_sqlite_and_wal(path)
    if raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return inspect_png_ihdr_and_lsb(raw, path.name)
    if raw.startswith(b"RIFF") or ext == ".wav":
        return analyze_wav_lsb_and_morse(raw, path.name)
    if raw.startswith(b"%PDF-"):
        return inspect_pdf_deep(raw, path.name)
    if raw.startswith(b"PK\x03\x04") or ext in (".docx", ".xlsx", ".pptx", ".zip"):
        return inspect_ooxml_or_zip_metadata(raw, path.name)
    if ext in (".img", ".dd", ".fat", ".raw", ".bin"):
        return carve_raw_disk_magic(raw, path.name)
    return _make_result("forensics_stego_dispatcher")


# ==============================================================================
# 4. NETWORK, OSINT, CLOUD/CONTAINER & MISC ANALYZERS
# ==============================================================================

def _parse_dns_name(pkt: bytes, off: int, depth: int = 0) -> tuple[str, int]:
    if depth > 8 or off >= len(pkt):
        return "", off
    labels: list[str] = []
    pos = off
    jumped = False
    end_pos = off
    while pos < len(pkt):
        ln = pkt[pos]
        if ln == 0:
            if not jumped:
                end_pos = pos + 1
            break
        if (ln & 0xC0) == 0xC0:
            if pos + 1 >= len(pkt):
                break
            ptr = ((ln & 0x3F) << 8) | pkt[pos + 1]
            if not jumped:
                end_pos = pos + 2
                jumped = True
            sub, _ = _parse_dns_name(pkt, ptr, depth + 1)
            if sub:
                labels.append(sub)
            break
        pos += 1
        if pos + ln > len(pkt):
            break
        labels.append(pkt[pos : pos + ln].decode("ascii", errors="ignore"))
        pos += ln
    return ".".join(labels), end_pos


def _decode_http_chunked_and_gzip(raw_stream: bytes) -> str:
    txt_parts: list[str] = []
    # Split concatenated HTTP messages lightly
    for block in re.split(rb"(?=(?:HTTP/1\.[01] |GET |POST |PUT |PATCH |DELETE ))", raw_stream):
        if not block.strip():
            continue
        sep = block.find(b"\r\n\r\n")
        if sep == -1:
            txt_parts.append(block.decode("utf-8", errors="ignore"))
            continue
        hdr_raw = block[:sep].decode("latin-1", errors="ignore")
        body = block[sep + 4 :]
        low_hdr = hdr_raw.lower()
        if "transfer-encoding: chunked" in low_hdr:
            out_b = bytearray()
            pos = 0
            while pos < len(body):
                nl = body.find(b"\r\n", pos)
                if nl == -1:
                    break
                sz_s = body[pos:nl].split(b";", 1)[0].strip()
                try:
                    sz = int(sz_s, 16)
                except ValueError:
                    break
                if sz == 0:
                    break
                pos = nl + 2
                out_b.extend(body[pos : pos + sz])
                pos += sz + 2
            body = bytes(out_b)
        if "content-encoding: gzip" in low_hdr or body.startswith(b"\x1f\x8b"):
            try:
                body = gzip.decompress(body)
            except Exception:
                pass
        elif "content-encoding: deflate" in low_hdr:
            try:
                body = zlib.decompress(body)
            except Exception:
                try:
                    body = zlib.decompress(body, -15)
                except Exception:
                    pass
        txt_parts.append(hdr_raw + "\n" + body.decode("utf-8", errors="ignore"))
    return "\n---\n".join(txt_parts)


def analyze_pcap_deep(raw: bytes, source_name: str = "capture.pcap") -> dict[str, Any]:
    """Pure-Python PCAP/PCAPNG TCP reassembler, HTTP chunked/gzip decoder, DNS exfil joiner & credential extractor."""
    res = _make_result("pcap_pcapng_deep_analyzer")
    if len(raw) < 24:
        res["errors"].append("pcap_too_small")
        return res
    magic = raw[:4]
    packets: list[tuple[int, bytes]] = []  # (linktype, frame_bytes)
    fmt = ""
    if magic in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4"):
        fmt = "pcap"
        end = "<" if magic == b"\xd4\xc3\xb2\xa1" else ">"
        linktype = struct.unpack(end + "I", raw[20:24])[0]
        pos = 24
        while pos + 16 <= len(raw) and len(packets) < 10000:
            _, _, incl_len, _ = struct.unpack(end + "IIII", raw[pos : pos + 16])
            pos += 16
            if incl_len > len(raw) - pos or incl_len > 65536:
                break
            packets.append((linktype, raw[pos : pos + incl_len]))
            pos += incl_len
    elif magic == b"\x0a\x0d\x0d\x0a":
        fmt = "pcapng"
        pos = 0
        linktypes: dict[int, int] = {}
        while pos + 12 <= len(raw) and len(packets) < 10000:
            btype, blen = struct.unpack("<II", raw[pos : pos + 8])
            if blen < 12 or pos + blen > len(raw):
                break
            if btype == 1 and blen >= 20:  # IDB
                lt = struct.unpack("<H", raw[pos + 8 : pos + 10])[0]
                linktypes[len(linktypes)] = lt
            elif btype == 6 and blen >= 32:  # EPB
                if_id = struct.unpack("<I", raw[pos + 8 : pos + 12])[0]
                cap_len = struct.unpack("<I", raw[pos + 20 : pos + 24])[0]
                if 28 + cap_len <= blen:
                    packets.append((linktypes.get(if_id, 1), raw[pos + 28 : pos + 28 + cap_len]))
            pos += blen
    else:
        res["errors"].append("not_pcap_or_pcapng")
        return res

    tcp_flows: dict[tuple[str, int, str, int], list[tuple[int, bytes]]] = {}
    dns_queries: list[str] = []
    udp_blobs: list[str] = []

    for linktype, frame in packets:
        ip_off = -1
        if linktype == 1 and len(frame) >= 14:  # Ethernet
            etype = struct.unpack(">H", frame[12:14])[0]
            if etype == 0x0800:
                ip_off = 14
            elif etype == 0x8100 and len(frame) >= 18:
                if struct.unpack(">H", frame[16:18])[0] == 0x0800:
                    ip_off = 18
        elif linktype in (101, 228):  # Raw IPv4
            ip_off = 0
        elif linktype == 0 and len(frame) >= 4:  # Loopback
            ip_off = 4
        if ip_off == -1 or ip_off + 20 > len(frame):
            continue
        ver_ihl = frame[ip_off]
        if (ver_ihl >> 4) != 4:
            continue
        ihl = (ver_ihl & 0x0F) * 4
        total_len = struct.unpack(">H", frame[ip_off + 2 : ip_off + 4])[0]
        proto = frame[ip_off + 9]
        src_ip = ".".join(str(b) for b in frame[ip_off + 12 : ip_off + 16])
        dst_ip = ".".join(str(b) for b in frame[ip_off + 16 : ip_off + 20])
        l4_start = ip_off + ihl
        l4_end = min(len(frame), ip_off + total_len) if total_len >= ihl else len(frame)
        if l4_start >= l4_end:
            continue
        l4 = frame[l4_start:l4_end]
        if proto == 6 and len(l4) >= 20:  # TCP
            sport, dport, seq = struct.unpack(">HHI", l4[:8])
            data_off = ((l4[12] >> 4) & 0x0F) * 4
            payload = l4[data_off:]
            if payload:
                key = (src_ip, sport, dst_ip, dport)
                tcp_flows.setdefault(key, []).append((seq, payload))
        elif proto == 17 and len(l4) >= 8:  # UDP
            sport, dport = struct.unpack(">HH", l4[:4])
            payload = l4[8:]
            if (sport == 53 or dport == 53) and len(payload) >= 13:
                qname, _ = _parse_dns_name(payload, 12)
                if qname and qname not in dns_queries:
                    dns_queries.append(qname)
            elif payload:
                s = payload.decode("utf-8", errors="ignore")
                if _is_printable(s, 0.85):
                    udp_blobs.append(s)

    # Reassemble TCP streams ordered by sequence number (dedup overlapping seqs)
    reassembled_texts: list[str] = []
    creds: list[str] = []
    for flow, segs in list(tcp_flows.items())[:30]:
        segs.sort(key=lambda x: x[0])
        seen_seq: set[int] = set()
        buf = bytearray()
        for seq, data in segs:
            if seq in seen_seq:
                continue
            seen_seq.add(seq)
            buf.extend(data)
        raw_stream = bytes(buf)
        if b"HTTP/1." in raw_stream or raw_stream.startswith((b"GET ", b"POST ", b"PUT ")):
            decoded_http = _decode_http_chunked_and_gzip(raw_stream)
            reassembled_texts.append(decoded_http)
            res["blobs"].append((f"{source_name} [http_stream {flow[0]}:{flow[1]}->{flow[2]}:{flow[3]}]", "net_http_reassembled", decoded_http[:12000]))
        else:
            stxt = raw_stream.decode("utf-8", errors="ignore")
            if stxt.strip():
                reassembled_texts.append(stxt)
                res["blobs"].append((f"{source_name} [tcp_stream {flow[0]}:{flow[1]}->{flow[2]}:{flow[3]}]", "net_tcp_reassembled", stxt[:12000]))

    # Extract credentials/tokens from reassembled streams
    joined_all = "\n".join(reassembled_texts)
    for bm in re.findall(r"Authorization:\s*Basic\s+([A-Za-z0-9+/=]+)", joined_all, re.I):
        try:
            dec = base64.b64decode(bm + "=" * ((4 - len(bm) % 4) % 4)).decode("utf-8", errors="ignore")
            creds.append(f"HTTP-Basic:{dec}")
            res["blobs"].append((f"{source_name} [http_basic]", "net_cred_basic", dec))
        except Exception:
            pass
    for br in re.findall(r"Authorization:\s*Bearer\s+([A-Za-z0-9_.\-]{8,240})", joined_all, re.I):
        creds.append(f"HTTP-Bearer:{_redact_secret(br)}")
        res["blobs"].append((f"{source_name} [http_bearer]", "net_cred_bearer", br))
    for ftp_m in re.findall(r"(?m)^(USER|PASS)\s+([^\r\n]+)", joined_all):
        creds.append(f"FTP-{ftp_m[0]}:{ftp_m[1].strip()}")
    if "AUTH PLAIN" in joined_all.upper() or "MAIL FROM:" in joined_all.upper():
        for sm in re.findall(r"(?m)^(?:MAIL FROM|RCPT TO):\s*([^\r\n]+)", joined_all, re.I):
            creds.append(f"SMTP:{sm.strip()}")

    # DNS exfiltration label joiner (hex & base32)
    dns_joined_decoded: list[str] = []
    if dns_queries:
        by_domain: dict[str, list[str]] = {}
        for q in dns_queries:
            parts = q.strip(".").split(".")
            if len(parts) >= 3:
                base_dom = ".".join(parts[-2:])
                sub = "".join(parts[:-2])
                by_domain.setdefault(base_dom, []).append(sub)
        for dom, subs in by_domain.items():
            combined = "".join(subs)
            if re.fullmatch(r"[0-9a-fA-F]+", combined) and len(combined) >= 8 and len(combined) % 2 == 0:
                try:
                    hx_dec = bytes.fromhex(combined).decode("utf-8", errors="ignore")
                    if hx_dec.strip():
                        dns_joined_decoded.append(hx_dec)
                        res["blobs"].append((f"{source_name} [dns_hex:{dom}]", "net_dns_exfil_hex", hx_dec))
                except Exception:
                    pass
            b32_c = combined.upper()
            if re.fullmatch(r"[A-Z2-7=]+", b32_c) and len(b32_c) >= 8:
                try:
                    pad = b32_c + "=" * ((8 - len(b32_c) % 8) % 8)
                    b32_dec = base64.b32decode(pad).decode("utf-8", errors="ignore")
                    if b32_dec.strip() and _is_printable(b32_dec, 0.85):
                        dns_joined_decoded.append(b32_dec)
                        res["blobs"].append((f"{source_name} [dns_b32:{dom}]", "net_dns_exfil_base32", b32_dec))
                except Exception:
                    pass
        res["blobs"].append((f"{source_name} [dns_queries]", "net_dns_queries", "\n".join(dns_queries)[:6000]))

    res["observations"].append({
        "format": fmt,
        "packets": len(packets),
        "tcp_flows": len(tcp_flows),
        "dns_queries": len(dns_queries),
        "credentials_count": len(creds),
        "dns_exfil_decoded": dns_joined_decoded[:8],
    })
    res["ok"] = bool(packets)
    return res


def _dms_to_decimal(dms: Any, ref: str) -> float | None:
    try:
        vals = [float(v[0]) / float(v[1]) if isinstance(v, tuple) else float(v) for v in dms]
        if len(vals) != 3:
            return None
        dec = vals[0] + vals[1] / 60.0 + vals[2] / 3600.0
        if ref.upper() in ("S", "W"):
            dec = -dec
        return round(dec, 6)
    except Exception:
        return None


def convert_exif_gps_and_correlate(paths_or_bytes: list[tuple[str, bytes]]) -> dict[str, Any]:
    """Convert EXIF GPS rationals to decimal degrees and correlate entities across multiple files."""
    res = _make_result("osint_exif_gps_correlator")
    gps_hits: list[dict[str, Any]] = []
    entity_map: dict[str, set[str]] = {}

    def _record_entity(kind: str, val: str, src: str) -> None:
        key = f"{kind}:{val.lower()}"
        entity_map.setdefault(key, set()).add(src)

    for src, raw in paths_or_bytes[:20]:
        if _HAS_PIL and raw.startswith((b"\xff\xd8\xff", b"\x89PNG\r\n\x1a\n", b"II*\x00", b"MM\x00*")):
            try:
                im = _PILImage.open(io.BytesIO(raw))
                exif = im.getexif()
                gps_ifd = exif.get_ifd(0x8825) if hasattr(exif, "get_ifd") else {}
                if gps_ifd:
                    lat_dms = gps_ifd.get(2)
                    lat_ref = str(gps_ifd.get(1) or "N")
                    lon_dms = gps_ifd.get(4)
                    lon_ref = str(gps_ifd.get(3) or "E")
                    lat = _dms_to_decimal(lat_dms, lat_ref) if lat_dms else None
                    lon = _dms_to_decimal(lon_dms, lon_ref) if lon_dms else None
                    if lat is not None and lon is not None:
                        gps_hits.append({"source": src, "lat": lat, "lon": lon})
                        res["blobs"].append((f"{src} [exif_gps]", "osint_exif_gps", f"lat={lat}, lon={lon}"))
            except Exception:
                pass
        txt = raw.decode("utf-8", errors="ignore")
        # Also support textual DMS coordinates in metadata dumps
        dm = re.search(r"(\d{1,3})\s*(?:deg|°)\s*(\d{1,2})'\s*(\d{1,2}(?:\.\d+)?)\"?\s*([NS])[,\s]+(\d{1,3})\s*(?:deg|°)\s*(\d{1,2})'\s*(\d{1,2}(?:\.\d+)?)\"?\s*([EW])", txt)
        if dm:
            lat = _dms_to_decimal((float(dm.group(1)), float(dm.group(2)), float(dm.group(3))), dm.group(4))
            lon = _dms_to_decimal((float(dm.group(5)), float(dm.group(6)), float(dm.group(7))), dm.group(8))
            if lat is not None and lon is not None:
                gps_hits.append({"source": src, "lat": lat, "lon": lon})
                res["blobs"].append((f"{src} [text_dms_gps]", "osint_exif_gps", f"lat={lat}, lon={lon}"))
        for em in re.findall(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", txt)[:30]:
            _record_entity("email", em, src)
        for un in re.findall(r"(?:user(?:name)?|author|handle)\s*[:=]\s*['\"]?([A-Za-z0-9_.\-]{3,32})", txt, re.I)[:20]:
            _record_entity("username", un, src)
        for hh in re.findall(r"\b[0-9a-fA-F]{32}\b|\b[0-9a-fA-F]{64}\b", txt)[:15]:
            _record_entity("hash", hh, src)

    shared_entities = {k: sorted(v) for k, v in entity_map.items() if len(v) >= 2}
    res["observations"].append({"gps_coordinates": gps_hits, "shared_entities": shared_entities})
    res["ok"] = bool(gps_hits or shared_entities)
    return res


def audit_cloud_container_config(text: str, filename: str = "") -> dict[str, Any]:
    """Static auditor for K8s YAML, Dockerfiles, Terraform HCL, and IAM JSON policies."""
    res = _make_result("cloud_container_config_auditor")
    findings: list[dict[str, str]] = []
    fn_low = filename.lower()

    def _add(sev: str, rule: str, detail: str) -> None:
        findings.append({"severity": sev, "rule": rule, "detail": detail})

    # 1. IAM JSON Policy
    stripped = text.strip()
    if stripped.startswith("{") and ("Statement" in text or "Action" in text):
        try:
            obj = json.loads(stripped)
            stmts = obj.get("Statement") or []
            if isinstance(stmts, dict):
                stmts = [stmts]
            for idx, st in enumerate(stmts):
                if not isinstance(st, dict) or st.get("Effect") != "Allow":
                    continue
                act = st.get("Action")
                rsc = st.get("Resource")
                pr = st.get("Principal")
                acts = act if isinstance(act, list) else [act]
                rscs = rsc if isinstance(rsc, list) else [rsc]
                if "*" in acts and "*" in rscs:
                    _add("HIGH", "IAM_WILDCARD_ADMIN", f"Statement[{idx}] grants Action='*' on Resource='*'")
                if pr == "*" or (isinstance(pr, dict) and pr.get("AWS") == "*"):
                    _add("HIGH", "IAM_PUBLIC_PRINCIPAL", f"Statement[{idx}] allows Principal='*'")
        except Exception:
            pass

    # 2. Kubernetes YAML
    if _HAS_YAML and ("apiVersion:" in text and "kind:" in text):
        try:
            for doc in _yaml.safe_load_all(text):
                if not isinstance(doc, dict):
                    continue
                kind = str(doc.get("kind") or "")
                spec = doc.get("spec") or {}
                if isinstance(spec, dict) and "template" in spec:
                    spec = (spec.get("template") or {}).get("spec") or {}
                if isinstance(spec, dict):
                    if spec.get("hostNetwork"):
                        _add("HIGH", "K8S_HOST_NETWORK", f"{kind} enables hostNetwork: true")
                    if spec.get("hostPID"):
                        _add("HIGH", "K8S_HOST_PID", f"{kind} enables hostPID: true")
                    for c in (spec.get("containers") or []) + (spec.get("initContainers") or []):
                        if not isinstance(c, dict):
                            continue
                        sc = c.get("securityContext") or {}
                        if sc.get("privileged"):
                            _add("HIGH", "K8S_PRIVILEGED_CONTAINER", f"Container '{c.get('name')}' runs privileged: true")
                        if sc.get("runAsUser") == 0:
                            _add("MEDIUM", "K8S_RUN_AS_ROOT", f"Container '{c.get('name')}' sets runAsUser: 0")
                        if str(c.get("image") or "").endswith(":latest"):
                            _add("LOW", "K8S_LATEST_IMAGE", f"Container '{c.get('name')}' uses mutable :latest tag")
        except Exception as exc:
            res["errors"].append(f"yaml:{str(exc)[:100]}")

    # 3. Dockerfile
    if "dockerfile" in fn_low or re.search(r"(?m)^FROM\s+\S+", text):
        if re.search(r"(?m)^USER\s+root\b", text):
            _add("MEDIUM", "DOCKER_USER_ROOT", "Dockerfile explicitly runs as root")
        if re.search(r"(?m)^FROM\s+\S+:latest\b", text):
            _add("LOW", "DOCKER_LATEST_TAG", "Base image uses unpinned :latest tag")
        if re.search(r"(?m)^ADD\s+https?://", text):
            _add("MEDIUM", "DOCKER_REMOTE_ADD", "Dockerfile uses ADD with remote HTTP(S) URL")
        if re.search(r"(?m)^ENV\s+(?:PASSWORD|SECRET|API_KEY|TOKEN|AWS_SECRET_ACCESS_KEY)\s*[= ]", text, re.I):
            _add("HIGH", "DOCKER_SECRET_ENV", "Potential hardcoded credential/secret in ENV instruction (redacted)")

    # 4. Terraform HCL
    if fn_low.endswith(".tf") or re.search(r'\bresource\s+"aws_', text):
        if re.search(r'cidr_blocks\s*=\s*\[\s*"0\.0\.0\.0/0"\s*\]', text):
            _add("MEDIUM", "TF_OPEN_INGRESS", "Security group rule opens CIDR 0.0.0.0/0")
        if re.search(r'acl\s*=\s*"public-read(?:-write)?"', text):
            _add("HIGH", "TF_PUBLIC_S3_ACL", "S3 bucket ACL configured as public-read/write")
        if re.search(r"encrypted\s*=\s*false", text):
            _add("MEDIUM", "TF_UNENCRYPTED_RESOURCE", "Resource explicitly sets encrypted = false")

    res["observations"] = findings
    if findings:
        res["blobs"].append((filename or "cloud_config", "cloud_container_audit", json.dumps(findings, indent=2)))
    res["ok"] = bool(findings)
    return res


def interpret_brainfuck_ook(
    source: str,
    *,
    max_steps: int = 100_000,
    memory_size: int = 4096,
    stdin_data: str = "",
) -> dict[str, Any]:
    """Bounded pure-memory Brainfuck / Ook! interpreter (zero I/O, zero host exec)."""
    res = _make_result("esolang_brainfuck_ook")
    # Convert Ook! tokens to Brainfuck if detected
    prog = source
    if "Ook." in source or "Ook!" in source or "Ook?" in source:
        toks = re.findall(r"Ook[.!?]", source)
        ook_map = {
            ("Ook.", "Ook?"): ">",
            ("Ook?", "Ook."): "<",
            ("Ook.", "Ook."): "+",
            ("Ook!", "Ook!"): "-",
            ("Ook!", "Ook."): ".",
            ("Ook.", "Ook!"): ",",
            ("Ook!", "Ook?"): "[",
            ("Ook?", "Ook!"): "]",
        }
        prog = "".join(ook_map.get((toks[i], toks[i + 1]), "") for i in range(0, len(toks) - 1, 2))
    else:
        prog = "".join(ch for ch in source if ch in "><+-.,[]")

    if not prog:
        res["errors"].append("no_valid_bf_or_ook_instructions")
        return res

    # Precompute matching brackets
    stack: list[int] = []
    jumps: dict[int, int] = {}
    for idx, ch in enumerate(prog):
        if ch == "[":
            stack.append(idx)
        elif ch == "]":
            if not stack:
                res["errors"].append("unmatched_closing_bracket")
                return res
            left = stack.pop()
            jumps[left] = idx
            jumps[idx] = left
    if stack:
        res["errors"].append("unmatched_opening_bracket")
        return res

    tape = bytearray(memory_size)
    dp = 0
    ip = 0
    in_pos = 0
    out = bytearray()
    steps = 0
    truncated = False

    while ip < len(prog):
        if steps >= max_steps:
            truncated = True
            break
        cmd = prog[ip]
        if cmd == ">":
            dp = (dp + 1) % memory_size
        elif cmd == "<":
            dp = (dp - 1) % memory_size
        elif cmd == "+":
            tape[dp] = (tape[dp] + 1) & 0xFF
        elif cmd == "-":
            tape[dp] = (tape[dp] - 1) & 0xFF
        elif cmd == ".":
            out.append(tape[dp])
            if len(out) >= 16384:
                truncated = True
                break
        elif cmd == ",":
            tape[dp] = ord(stdin_data[in_pos]) & 0xFF if in_pos < len(stdin_data) else 0
            in_pos += 1
        elif cmd == "[" and tape[dp] == 0:
            ip = jumps[ip]
        elif cmd == "]" and tape[dp] != 0:
            ip = jumps[ip]
        ip += 1
        steps += 1

    output_txt = out.decode("utf-8", errors="ignore")
    res["observations"].append({"steps": steps, "truncated": truncated, "output_len": len(output_txt)})
    if output_txt:
        res["blobs"].append(("esolang_output", "misc_bf_ook_interp", output_txt))
    res["ok"] = True
    return res


def analyze_misc_artifact(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return _make_result("misc_artifact_dispatcher")
    raw = path.read_bytes()
    ext = path.suffix.lower()
    if raw[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a") or ext in (".pcap", ".pcapng"):
        return analyze_pcap_deep(raw, path.name)
    txt = raw[:262144].decode("utf-8", errors="ignore")
    if ext in (".yaml", ".yml", ".tf", ".json") or path.name.lower().startswith("dockerfile"):
        cfg_r = audit_cloud_container_config(txt, path.name)
        if cfg_r["ok"]:
            return cfg_r
    if ext in (".bf", ".b", ".ook") or (len(txt) >= 12 and sum(1 for c in txt if c in "><+-.,[]") / max(1, len(txt.strip())) >= 0.85) or "Ook." in txt:
        return interpret_brainfuck_ook(txt)
    return _make_result("misc_artifact_dispatcher")


__all__ = [
    "analyze_aes_with_companion_keys",
    "analyze_apk_or_dex",
    "analyze_crash_dump_and_cyclic",
    "analyze_crypto_artifacts",
    "analyze_elf_capstone_xor",
    "analyze_forensics_or_stego_artifact",
    "analyze_misc_artifact",
    "analyze_pcap_deep",
    "analyze_pyc_bytecode",
    "analyze_re_artifact",
    "analyze_rsa_suite",
    "analyze_wav_lsb_and_morse",
    "audit_cloud_container_config",
    "carve_raw_disk_magic",
    "carve_sqlite_and_wal",
    "convert_exif_gps_and_correlate",
    "decode_baconian",
    "decode_base58",
    "decode_polybius",
    "decrypt_affine",
    "decrypt_columnar_transposition",
    "dh_bsgs",
    "inspect_ooxml_or_zip_metadata",
    "inspect_pdf_deep",
    "inspect_png_ihdr_and_lsb",
    "interpret_brainfuck_ook",
    "parse_java_class",
    "parse_wasm_module",
    "recover_lcg_params",
    "rsa_common_modulus",
    "rsa_fermat",
    "rsa_hastad_e3",
    "rsa_pollard_p_minus_1",
    "rsa_wiener",
    "scan_git_repository",
    "solve_modular_crt",
    "solve_modular_polynomial",
]
