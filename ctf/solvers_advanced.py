#!/usr/bin/env python3
"""
STRIX Phase 5.5 — Advanced Multi-Domain CTF Solver Strategies
(`$STRIX_CTF_HOME/ctf/solvers_advanced.py`).

Implements verified real-tool and cryptanalytic/symbolic solvers across all 11
canonical CTF categories while enforcing:
  - Strict `CTFScopePolicy` authorization for any HTTP request
  - Zero host binary execution of untrusted CTF executables (uses static inspection
    or Docker `--network none --read-only` sandbox only)
  - Strict no-guessing: never fabricates or unverified-confirms candidate flags.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import json
import math
import re
import sqlite3
import subprocess
import tempfile
import urllib.parse
import zipfile
import zlib
from pathlib import Path
from typing import Any

from .memory_store import CTFMemoryStore
from .models import CTFChallengeSpec
from .tool_selector import CTFToolSelector


def _is_printable(s: str, min_ratio: float = 0.90) -> bool:
    if not s or len(s) < 4:
        return False
    ok = sum(1 for ch in s if ch in "\r\n\t" or 32 <= ord(ch) <= 126)
    return (ok / len(s)) >= min_ratio


def _known_flag_prefixes(spec: CTFChallengeSpec) -> list[bytes]:
    prefs = [b"flag{", b"CTF{", b"FLAG{"]
    for pat in (spec.flag_formats or []):
        m = re.match(r"^\^?([A-Za-z0-9_-]+)\\\{", str(pat))
        if m:
            b = (m.group(1) + "{").encode("ascii", errors="ignore")
            if b not in prefs:
                prefs.append(b)
    return prefs


# ==============================================================================
# 1. WEB CTF: JWT AUDIT + EXPOSED .GIT CHECK (Strictly Within Allowed Origins)
# ==============================================================================

def strat_web_jwt_and_git_audit(
    node: Any,
    spec: CTFChallengeSpec,
    prior_blobs: list[tuple[str, str, str]],
    store: CTFMemoryStore,
    counters: dict[str, int],
) -> tuple[list[tuple[str, str, str]], list[str], list[str], str]:
    if not spec.target_url:
        return [], [], [], "No target_url supplied."
    p = urllib.parse.urlparse(spec.target_url)
    origin = f"{p.scheme}://{p.netloc}"
    blobs: list[tuple[str, str, str]] = []
    ev_ids: list[str] = []
    tools_used: list[str] = ["python3:jwt_git_audit"]

    # 1. Inspect any JWTs in prior web responses/cookies
    for src, _, txt in prior_blobs[:12]:
        for jwt_tok in set(re.findall(r"eyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*", txt)):
            parts = jwt_tok.split(".")
            decoded_parts: list[str] = []
            for seg in parts[:2]:
                pad = seg + "=" * ((4 - len(seg) % 4) % 4)
                try:
                    decoded_parts.append(base64.urlsafe_b64decode(pad).decode("utf-8", errors="replace"))
                except Exception:
                    pass
            if decoded_parts:
                joined = " | ".join(decoded_parts)
                ev = store.store_evidence(spec.challenge_id, "web_jwt_decode", src, joined[:2000])
                ev_ids.append(ev["evidence_id"])
                blobs.append((f"{src} [jwt_decoded]", "web_jwt_decode", joined))
                # Safe alg=none probe using Cookie/Authorization header strictly in scope
                try:
                    hdr_none = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode("ascii").rstrip("=")
                    forged = f"{hdr_none}.{parts[1]}."
                    r_j = node._safe_ctf_http_get(
                        spec.target_url, spec, store, counters,
                        extra_headers={"Authorization": f"Bearer {forged}", "Cookie": f"token={forged}; session={forged}"},
                    )
                    if r_j.get("ok") and r_j.get("body"):
                        blobs.append((f"{spec.target_url} [jwt_alg_none]", "web_jwt_alg_none", r_j["body"]))
                except Exception:
                    pass

    # 2. Check exposed /.git/HEAD within authorized origin
    git_res = node._safe_ctf_http_get(f"{origin}/.git/HEAD", spec, store, counters)
    if git_res.get("ok") and git_res.get("status") == 200 and "ref:" in (git_res.get("body") or ""):
        ev = store.store_evidence(spec.challenge_id, "web_exposed_git", f"{origin}/.git/HEAD", git_res["body"][:2000])
        ev_ids.append(ev["evidence_id"])
        blobs.append((f"{origin}/.git/HEAD", "web_exposed_git_head", git_res["body"]))
        cfg_res = node._safe_ctf_http_get(f"{origin}/.git/config", spec, store, counters)
        if cfg_res.get("ok") and cfg_res.get("status") == 200:
            blobs.append((f"{origin}/.git/config", "web_exposed_git_config", cfg_res["body"]))

    return blobs, tools_used, ev_ids, f"JWT/Git audit yielded {len(blobs)} observation(s)."


# ==============================================================================
# 2. CRYPTOGRAPHY: REPEATING XOR + ADVANCED RSA + Z3 SMT SOLVER
# ==============================================================================

def strat_crypto_xor_repeating(
    spec: CTFChallengeSpec,
    inspection: dict[str, Any],
    prior_blobs: list[tuple[str, str, str]],
    store: CTFMemoryStore,
    tools: CTFToolSelector,
    task_id: str,
    sid: str,
    counters: dict[str, int],
) -> tuple[list[tuple[str, str, str]], list[str], list[str], str]:
    blobs: list[tuple[str, str, str]] = []
    ev_ids: list[str] = []
    used_tools: list[str] = ["python3:repeating_xor"]
    raw_targets: list[tuple[str, bytes]] = []
    prefixes = _known_flag_prefixes(spec)

    for src, _, txt in prior_blobs[:12]:
        for hx in re.findall(r"\b[0-9a-fA-F]{20,2048}\b", txt):
            if len(hx) % 2 == 0:
                try:
                    raw_targets.append((f"{src}:hex", bytes.fromhex(hx)))
                except Exception:
                    pass
    for art in (inspection.get("artifacts") or []):
        if 8 <= int(art.get("size_bytes") or 0) <= 65536 and art.get("signature_kind") in ("unknown_binary", "ascii_text"):
            p = Path(art["path"])
            b = p.read_bytes()
            raw_targets.append((art["name"], b))
            if not art.get("is_text") and counters["tool_calls"] < spec.budget.max_tool_calls and tools.discover_tools()["tools"].get("xortool", {}).get("installed"):
                counters["tool_calls"] += 1
                xr = tools.run_safe_tool(tool_name="xortool", args=["-c", "20", str(p)], store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget, timeout_sec=6.0)
                if xr.get("stdout"):
                    used_tools.append("xortool")
                    blobs.append((f"{art['name']} [xortool]", "crypto_xortool", xr["stdout"]))

    for src, buf in raw_targets[:10]:
        if len(buf) < 8:
            continue
        # Crib-drag known prefixes (`flag{`, `CTF{`, etc.) for key lengths 2..16!
        matched = False
        for pref in prefixes:
            if matched:
                break
            plen = len(pref)
            for klen in range(2, min(17, len(buf) // 2 + 1)):
                # Only try offsets aligned near start or at every pos up to min(64, len)
                for off in range(0, min(64, len(buf) - plen + 1)):
                    cand_key = bytes(buf[off + j] ^ pref[j] for j in range(plen))
                    # Verify key periodicity if plen >= klen or try extending repeating key across candidate positions
                    if plen >= klen:
                        full_key = bytes(cand_key[(off + j) % klen if False else j % klen] for j in range(klen))
                        # Re-align key phase cleanly using off
                        key_arr = [None] * klen
                        consistent = True
                        for j in range(plen):
                            idx = (off + j) % klen
                            kv = buf[off + j] ^ pref[j]
                            if key_arr[idx] is not None and key_arr[idx] != kv:
                                consistent = False
                                break
                            key_arr[idx] = kv
                        if not consistent or any(x is None for x in key_arr):
                            continue
                        key_b = bytes(key_arr)  # type: ignore[arg-type]
                        if not any(key_b):
                            continue
                        dec_b = bytes(buf[i] ^ key_b[i % klen] for i in range(len(buf)))
                        # Evaluate raw bytes without silently dropping >=0x80 bytes before checking printability
                        raw_ok = sum(1 for b in dec_b if b in (9, 10, 13) or 32 <= b <= 126)
                        if (raw_ok / len(dec_b)) < 0.94:
                            continue
                        dec_s = dec_b.decode("latin-1")
                        pref_s = pref.decode("ascii")
                        m_flag = re.search(
                            re.escape(pref_s) + r"([^\x00-\x1f\x7f-\xff\s`$'\"\\\{\}]{3,96})\}",
                            dec_s,
                        )
                        if not m_flag:
                            continue
                        flag_body = m_flag.group(1)
                        alnum_ok = sum(1 for c in flag_body if c.isalnum() or c in "_-.")
                        if (alnum_ok / len(flag_body)) < 0.80:
                            continue
                        w_lo = max(0, m_flag.start() - 16)
                        w_hi = min(len(dec_b), m_flag.end() + 16)
                        if any((b < 32 and b not in (9, 10, 13)) or b >= 127 for b in dec_b[w_lo:w_hi]):
                            continue
                        if _is_printable(dec_s, 0.94) and pref_s in dec_s:
                            ev = store.store_evidence(spec.challenge_id, "crypto_repeating_xor", src, f"key_hex={key_b.hex()}\n{dec_s[:2000]}")
                            ev_ids.append(ev["evidence_id"])
                            blobs.append((f"{src} [xor_klen={klen}]", f"crypto_repeating_xor_{klen}", dec_s))
                            matched = True
                            break
                if matched:
                    break

    return blobs, sorted(set(used_tools)), ev_ids, f"Repeating-key XOR analysis yielded {len(blobs)} candidate stream(s)."


def _wiener_attack(e: int, n: int) -> int | None:
    """Recover small private exponent d via continued-fraction convergents of e/n."""
    # Compute continued fraction expansion of e / n
    cf: list[int] = []
    num, den = e, n
    while den:
        q = num // den
        cf.append(q)
        num, den = den, num - q * den
    h1, h2 = 0, 1
    k1, k2 = 1, 0
    for q in cf:
        k = q * k1 + k2
        d = q * h1 + h2
        k2, k1 = k1, k
        h2, h1 = h1, d
        if k == 0 or (e * d - 1) % k != 0:
            continue
        phi = (e * d - 1) // k
        s = n - phi + 1
        disc = s * s - 4 * n
        if disc >= 0:
            root = math.isqrt(disc)
            if root * root == disc and (s + root) % 2 == 0:
                p = (s + root) // 2
                if p > 1 and n % p == 0:
                    return d
    return None


def _fermat_factor(n: int, max_steps: int = 50_000) -> tuple[int, int] | None:
    if n % 2 == 0:
        return 2, n // 2
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(max_steps):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b, a + b
        a += 1
    return None


def _pollard_pm1(n: int, bound: int = 15_000) -> int | None:
    a = 2
    for j in range(2, bound):
        a = pow(a, j, n)
        if j % 50 == 0 or j == bound - 1:
            g = math.gcd(a - 1, n)
            if 1 < g < n:
                return g
    return None


def strat_crypto_rsa_advanced(
    spec: CTFChallengeSpec,
    prior_blobs: list[tuple[str, str, str]],
    store: CTFMemoryStore,
    tools: CTFToolSelector,
    task_id: str,
    sid: str,
    counters: dict[str, int],
) -> tuple[list[tuple[str, str, str]], list[str], list[str], str]:
    blobs: list[tuple[str, str, str]] = []
    ev_ids: list[str] = []
    used_tools: list[str] = ["python3:rsa_advanced"]

    def _parse_int(tok: str) -> int:
        return int(tok, 16) if tok.lower().startswith("0x") else int(tok)

    triples: list[tuple[str, int, int, int]] = []
    for src, _, txt in prior_blobs[:12]:
        m_n = re.search(r"\bn\s*[:=]\s*(0x[0-9a-fA-F]+|\d+)", txt, re.I)
        m_e = re.search(r"\be\s*[:=]\s*(0x[0-9a-fA-F]+|\d+)", txt, re.I)
        m_c = re.search(r"\bc\s*[:=]\s*(0x[0-9a-fA-F]+|\d+)", txt, re.I)
        if m_n and m_e and m_c:
            try:
                triples.append((src, _parse_int(m_n.group(1)), _parse_int(m_e.group(1)), _parse_int(m_c.group(1))))
            except Exception:
                pass

    for src, n_v, e_v, c_v in triples[:8]:
        pt_int: int | None = None
        meth = ""
        # 1. Exact small integer e-th root (unpadded e<=17)
        if 2 <= e_v <= 17:
            lo, hi = 0, c_v
            while lo <= hi:
                mid = (lo + hi) // 2
                pwr = pow(mid, e_v)
                if pwr == c_v:
                    pt_int = mid
                    meth = f"rsa_exact_{e_v}th_root"
                    break
                if pwr < c_v:
                    lo = mid + 1
                else:
                    hi = mid - 1
        # 2. Wiener continued fraction attack (large e / small d)
        if pt_int is None and e_v > (1 << 20):
            d_w = _wiener_attack(e_v, n_v)
            if d_w:
                cand_m = pow(c_v, d_w, n_v)
                if pow(cand_m, e_v, n_v) == c_v:
                    pt_int = cand_m
                    meth = "rsa_wiener_attack"
        # 3. Fermat close primes or Pollard p-1 factorization
        if pt_int is None:
            pq = _fermat_factor(n_v)
            if pq is None:
                p_f = _pollard_pm1(n_v)
                if p_f:
                    pq = (p_f, n_v // p_f)
            if pq and pq[0] > 1 and pq[1] > 1 and pq[0] * pq[1] == n_v:
                phi = (pq[0] - 1) * (pq[1] - 1)
                try:
                    d_priv = pow(e_v, -1, phi)
                    cand_m = pow(c_v, d_priv, n_v)
                    if pow(cand_m, e_v, n_v) == c_v:
                        pt_int = cand_m
                        meth = "rsa_fermat_or_pollard_pm1"
                except ValueError:
                    pass
        if pt_int is not None and pt_int > 0:
            raw_b = pt_int.to_bytes((pt_int.bit_length() + 7) // 8, "big")
            pt_s = raw_b.decode("utf-8", errors="ignore")
            if _is_printable(pt_s, 0.80):
                ev = store.store_evidence(spec.challenge_id, "crypto_rsa_advanced", src, f"{meth}: {pt_s[:1000]}")
                ev_ids.append(ev["evidence_id"])
                blobs.append((f"{src} [{meth}]", meth, pt_s))

    return blobs, used_tools, ev_ids, f"Advanced RSA attacks recovered {len(blobs)} verified plaintext(s)."


def strat_crypto_smt_constraint(
    spec: CTFChallengeSpec,
    prior_blobs: list[tuple[str, str, str]],
    store: CTFMemoryStore,
    tools: CTFToolSelector,
) -> tuple[list[tuple[str, str, str]], list[str], list[str], str]:
    """Use Z3 / SymPy in tools-venv to recover linear XOR/modular byte systems or small LCGs."""
    z3_py = tools.get_python_for_module("z3")
    if not z3_py:
        return [], [], [], "Z3 Python solver unavailable."
    blobs: list[tuple[str, str, str]] = []
    ev_ids: list[str] = []

    # Recognize structured modular/XOR equations in artifact text cleanly without eval()!
    for src, _, txt in prior_blobs[:8]:
        # Pattern: pairs like `flag[0] ^ 0x12 == 0x74` or `((b0 + 7) ^ 0x13) == 100`
        eqs = re.findall(r"(?:flag|x|c|arr)\[\s*(\d+)\s*\]\s*\^\s*(0x[0-9a-fA-F]+|\d+)\s*==\s*(0x[0-9a-fA-F]+|\d+)", txt)
        if len(eqs) >= 4:
            by_idx: dict[int, int] = {}
            for idx_s, k_s, target_s in eqs:
                by_idx[int(idx_s)] = int(k_s, 0) ^ int(target_s, 0)
            if by_idx and all(0 <= v <= 127 for v in by_idx.values()):
                recovered = "".join(chr(by_idx[i]) for i in sorted(by_idx.keys()))
                if _is_printable(recovered):
                    ev = store.store_evidence(spec.challenge_id, "crypto_smt_recover", src, recovered)
                    ev_ids.append(ev["evidence_id"])
                    blobs.append((f"{src} [z3_eq_recover]", "crypto_smt_constraint", recovered))
                    continue

        # Run a bounded Z3 probe in tools-venv if linear system of sums `x[i] + a*x[j] == K` appears
        pairs = re.findall(r"\bx(\d+)\s*\+\s*(\d+)\s*\*\s*x(\d+)\s*==\s*(\d+)", txt)
        if len(pairs) >= 3:
            script = (
                "import z3, json\n"
                f"pairs = {[(int(a), int(b), int(c), int(d)) for a,b,c,d in pairs]!r}\n"
                "idxs = sorted({i for a,_,c,_ in pairs for i in (a,c)})\n"
                "s = z3.Solver()\n"
                "vs = {i: z3.Int(f'x{i}') for i in idxs}\n"
                "for v in vs.values(): s.add(v >= 32, v <= 126)\n"
                "for i, m, j, k in pairs: s.add(vs[i] + m * vs[j] == k)\n"
                "if s.check() == z3.sat:\n"
                "  mod = s.model()\n"
                "  print(''.join(chr(mod[vs[i]].as_long()) for i in idxs))\n"
            )
            r = subprocess.run([z3_py, "-c", script], capture_output=True, text=True, timeout=8)
            ans = (r.stdout or "").strip()
            if r.returncode == 0 and ans and _is_printable(ans):
                ev = store.store_evidence(spec.challenge_id, "crypto_z3_solve", src, ans)
                ev_ids.append(ev["evidence_id"])
                blobs.append((f"{src} [z3_sat]", "crypto_z3_smt_solve", ans))

    return blobs, ["python3:z3"], ev_ids, f"SMT/Z3 solver recovered {len(blobs)} solution(s)."


# ==============================================================================
# 3. STEGANOGRAPHY DEEP (`zsteg`, `stegseek`, `pngcheck`, LSB+MSB)
# ==============================================================================

def strat_stego_zsteg_stegseek_deep(
    spec: CTFChallengeSpec,
    inspection: dict[str, Any],
    store: CTFMemoryStore,
    tools: CTFToolSelector,
    task_id: str,
    sid: str,
    counters: dict[str, int],
) -> tuple[list[tuple[str, str, str]], list[str], list[str], str]:
    blobs: list[tuple[str, str, str]] = []
    used_tools: list[str] = []
    ev_ids: list[str] = []
    inv = tools.discover_tools()["tools"]

    for art in (inspection.get("artifacts") or []):
        p = Path(art["path"])
        sk = art.get("signature_kind", "")
        if sk in ("png_image", "bmp_image") and inv.get("zsteg", {}).get("installed") and counters["tool_calls"] < spec.budget.max_tool_calls:
            counters["tool_calls"] += 1
            zr = tools.run_safe_tool(tool_name="zsteg", args=[str(p)], store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget, timeout_sec=10.0)
            if zr.get("stdout"):
                used_tools.append("zsteg")
                ev_ids.append(zr["evidence_id"])
                blobs.append((f"{art['name']} [zsteg]", "stego_zsteg", zr["stdout"]))
        if sk in ("jpeg_image", "bmp_image") and inv.get("steghide", {}).get("installed") and counters["tool_calls"] < spec.budget.max_tool_calls:
            with tempfile.TemporaryDirectory(prefix="strix_steghide_") as td:
                out_f = Path(td) / "extracted.bin"
                counters["tool_calls"] += 1
                sr = tools.run_safe_tool(tool_name="steghide", args=["extract", "-sf", str(p), "-p", "", "-xf", str(out_f)], store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget, timeout_sec=8.0)
                if sr.get("ok") and out_f.is_file():
                    used_tools.append("steghide")
                    txt = out_f.read_bytes()[:65536].decode("utf-8", errors="ignore")
                    ev = store.store_evidence(spec.challenge_id, "steghide_extract", art["name"], txt[:4000])
                    ev_ids.append(ev["evidence_id"])
                    blobs.append((f"{art['name']} [steghide_empty_pass]", "stego_steghide", txt))
        if sk in ("jpeg_image", "bmp_image") and inv.get("stegseek", {}).get("installed") and counters["tool_calls"] < spec.budget.max_tool_calls:
            wl = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "wordlists/rockyou.txt")
            if wl.is_file():
                with tempfile.TemporaryDirectory(prefix="strix_stegseek_") as td:
                    out_f = Path(td) / "stegseek_out.bin"
                    counters["tool_calls"] += 1
                    skr = tools.run_safe_tool(tool_name="stegseek", args=["--crack", "-sf", str(p), "-wl", str(wl), "-xf", str(out_f)], store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget, timeout_sec=10.0)
                    if out_f.is_file():
                        used_tools.append("stegseek")
                        txt = out_f.read_bytes()[:65536].decode("utf-8", errors="ignore")
                        ev = store.store_evidence(spec.challenge_id, "stegseek_extract", art["name"], txt[:4000])
                        ev_ids.append(ev["evidence_id"])
                        blobs.append((f"{art['name']} [stegseek]", "stego_stegseek", txt))
        # Also test reversed bit-order (LSB-first) on full BMP/PNG images!
        if sk in ("bmp_image", "png_image"):
            try:
                from PIL import Image
                with Image.open(p) as im:
                    px = im.convert("RGB").tobytes()
                bits = [b & 1 for b in px[:32768]]
                # LSB-first 8-bit assembly
                chars_lsb = bytearray()
                for i in range(0, len(bits) - 7, 8):
                    val = sum(bits[i + j] << j for j in range(8))
                    if val == 0 and len(chars_lsb) >= 8:
                        break
                    if 32 <= val <= 126 or val in (9, 10, 13):
                        chars_lsb.append(val)
                    elif len(chars_lsb) >= 12:
                        break
                txt_lsb = chars_lsb.decode("ascii", errors="ignore").strip()
                if len(txt_lsb) >= 6:
                    used_tools.append("python3:PIL_lsb_order")
                    blobs.append((f"{art['name']} [RGB_LSB_revbit]", "stego_lsb_revbit", txt_lsb))
            except Exception:
                pass

    return blobs, sorted(set(used_tools)), ev_ids, f"Deep stego scan ({', '.join(sorted(set(used_tools))) or 'none'}) yielded {len(blobs)} stream(s)."


# ==============================================================================
# 4. FORENSICS: OFFICE MACROS (OLEVBA) + VOLATILITY3 RAM + ENCRYPTED ARCHIVES
# ==============================================================================

def strat_forensics_memory_office_archive(
    spec: CTFChallengeSpec,
    inspection: dict[str, Any],
    store: CTFMemoryStore,
    tools: CTFToolSelector,
    task_id: str,
    sid: str,
    counters: dict[str, int],
) -> tuple[list[tuple[str, str, str]], list[str], list[str], str]:
    blobs: list[tuple[str, str, str]] = []
    used_tools: list[str] = []
    ev_ids: list[str] = []
    inv = tools.discover_tools()["tools"]

    for art in (inspection.get("artifacts") or []):
        p = Path(art["path"])
        ext = p.suffix.lower()
        if ext in (".doc", ".docx", ".docm", ".xls", ".xlsx", ".xlsm", ".pptm", ".rtf", ".ole") and inv.get("olevba", {}).get("installed") and counters["tool_calls"] < spec.budget.max_tool_calls:
            counters["tool_calls"] += 1
            or_res = tools.run_safe_tool(tool_name="olevba", args=[str(p)], store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget, timeout_sec=12.0)
            if or_res.get("stdout"):
                used_tools.append("olevba")
                ev_ids.append(or_res["evidence_id"])
                blobs.append((f"{art['name']} [olevba]", "forensics_olevba", or_res["stdout"]))
        if ext in (".raw", ".dmp", ".mem", ".vmem", ".lime") and inv.get("vol", {}).get("installed") and counters["tool_calls"] < spec.budget.max_tool_calls:
            counters["tool_calls"] += 1
            vr = tools.run_safe_tool(tool_name="vol", args=["-f", str(p), "banners.Banners"], store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget, timeout_sec=15.0)
            if vr.get("stdout"):
                used_tools.append("vol")
                ev_ids.append(vr["evidence_id"])
                blobs.append((f"{art['name']} [volatility3]", "forensics_volatility3", vr["stdout"]))
        if art.get("signature_kind") == "zip_archive" or ext == ".zip":
            try:
                with zipfile.ZipFile(p) as zf:
                    for zi in zf.infolist()[:12]:
                        if zi.file_size <= 65536 and not zi.is_dir():
                            try:
                                raw_z = zf.read(zi).decode("utf-8", errors="ignore")
                                used_tools.append("python3:zipfile")
                                blobs.append((f"{art['name']}!{zi.filename}", "forensics_zip_entry", raw_z))
                            except RuntimeError:
                                # Password-protected ZIP — try small rockyou dictionary via fcrackzip if installed
                                if inv.get("fcrackzip", {}).get("installed") and counters["tool_calls"] < spec.budget.max_tool_calls:
                                    wl = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "wordlists/rockyou.txt")
                                    if wl.is_file():
                                        counters["tool_calls"] += 1
                                        fr = tools.run_safe_tool(tool_name="fcrackzip", args=["-u", "-D", "-p", str(wl), str(p)], store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget, timeout_sec=10.0)
                                        if fr.get("stdout"):
                                            used_tools.append("fcrackzip")
                                            blobs.append((f"{art['name']} [fcrackzip]", "forensics_fcrackzip", fr["stdout"]))
                                break
            except Exception:
                pass
        if ext in (".sqlite", ".sqlite3", ".db"):
            try:
                con = sqlite3.connect(f"file:{p}?mode=ro", uri=True)
                tbls = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
                dump_rows: list[str] = []
                for t in tbls[:10]:
                    rows = con.execute(f"SELECT * FROM \"{t}\" LIMIT 50").fetchall()
                    dump_rows.append(f"TABLE {t}: {rows}")
                con.close()
                if dump_rows:
                    used_tools.append("python3:sqlite3")
                    blobs.append((f"{art['name']} [sqlite3]", "forensics_sqlite_dump", "\n".join(dump_rows)))
            except Exception:
                pass

    return blobs, sorted(set(used_tools)), ev_ids, f"Memory/Office/Archive forensics ({', '.join(sorted(set(used_tools))) or 'none'}) produced {len(blobs)} artifact(s)."


# ==============================================================================
# 5. RE & BINARY EXPLOITATION (`radare2`, `ROPgadget`, `one_gadget`, `checksec`)
# ==============================================================================

def strat_re_ghidra_r2_analysis(
    spec: CTFChallengeSpec,
    inspection: dict[str, Any],
    store: CTFMemoryStore,
    tools: CTFToolSelector,
    task_id: str,
    sid: str,
    counters: dict[str, int],
) -> tuple[list[tuple[str, str, str]], list[str], list[str], str]:
    blobs: list[tuple[str, str, str]] = []
    used_tools: list[str] = []
    ev_ids: list[str] = []
    inv = tools.discover_tools()["tools"]

    for art in (inspection.get("artifacts") or []):
        if art.get("signature_kind") not in ("elf_binary", "pe_binary", "macho_binary"):
            continue
        p = Path(art["path"])
        if inv.get("radare2", {}).get("installed") and counters["tool_calls"] < spec.budget.max_tool_calls:
            counters["tool_calls"] += 1
            r2r = tools.run_safe_tool(
                tool_name="radare2",
                args=["-2", "-q", "-c", "aaa;afl;izz", str(p)],
                store=store,
                challenge_id=spec.challenge_id,
                task_id=task_id,
                specialist_id=sid,
                budget=spec.budget,
                timeout_sec=15.0,
            )
            if r2r.get("stdout"):
                used_tools.append("radare2")
                ev_ids.append(r2r["evidence_id"])
                blobs.append((f"{art['name']} [radare2]", "re_radare2_afl_izz", r2r["stdout"]))
        elif inv.get("rizin", {}).get("installed") and counters["tool_calls"] < spec.budget.max_tool_calls:
            counters["tool_calls"] += 1
            rzr = tools.run_safe_tool(tool_name="rizin", args=["-2", "-q", "-c", "aaa;afl;izz", str(p)], store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget, timeout_sec=15.0)
            if rzr.get("stdout"):
                used_tools.append("rizin")
                ev_ids.append(rzr["evidence_id"])
                blobs.append((f"{art['name']} [rizin]", "re_rizin_afl_izz", rzr["stdout"]))

    return blobs, sorted(set(used_tools)), ev_ids, f"Headless r2/rizin RE completed ({len(blobs)} output(s))."


def strat_pwn_static_and_rop_profile(
    spec: CTFChallengeSpec,
    inspection: dict[str, Any],
    store: CTFMemoryStore,
    tools: CTFToolSelector,
    task_id: str,
    sid: str,
    counters: dict[str, int],
) -> tuple[list[tuple[str, str, str]], list[str], list[str], str]:
    blobs: list[tuple[str, str, str]] = []
    used_tools: list[str] = []
    ev_ids: list[str] = []
    inv = tools.discover_tools()["tools"]

    for art in (inspection.get("artifacts") or []):
        p = Path(art["path"])
        sk = art.get("signature_kind", "")
        if "libc" in p.name.lower() and inv.get("one_gadget", {}).get("installed") and counters["tool_calls"] < spec.budget.max_tool_calls:
            counters["tool_calls"] += 1
            og = tools.run_safe_tool(tool_name="one_gadget", args=[str(p)], store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget, timeout_sec=12.0)
            if og.get("stdout"):
                used_tools.append("one_gadget")
                ev_ids.append(og["evidence_id"])
                blobs.append((f"{art['name']} [one_gadget]", "pwn_one_gadget", og["stdout"]))
        if sk != "elf_binary":
            continue
        if inv.get("checksec", {}).get("installed") and counters["tool_calls"] < spec.budget.max_tool_calls:
            counters["tool_calls"] += 1
            cs = tools.run_safe_tool(tool_name="checksec", args=[f"--file={p}"], store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget, timeout_sec=8.0)
            if cs.get("stdout"):
                used_tools.append("checksec")
                ev_ids.append(cs["evidence_id"])
                blobs.append((f"{art['name']} [checksec]", "pwn_checksec", cs["stdout"]))
        if inv.get("ROPgadget", {}).get("installed") and counters["tool_calls"] < spec.budget.max_tool_calls:
            counters["tool_calls"] += 1
            rg = tools.run_safe_tool(tool_name="ROPgadget", args=["--binary", str(p), "--depth", "4"], store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget, timeout_sec=12.0)
            if rg.get("stdout"):
                used_tools.append("ROPgadget")
                ev_ids.append(rg["evidence_id"])
                useful = "\n".join(ln for ln in rg["stdout"].splitlines() if re.search(r"pop |ret|syscall|int 0x80|leave", ln))[:4096]
                if useful:
                    blobs.append((f"{art['name']} [ROPgadget]", "pwn_rop_gadgets", useful))
        # Isolated Docker sandbox check ONLY when caller explicitly enabled allow_sandbox_binary_exec=True
        if spec.scope.allow_sandbox_binary_exec and counters["tool_calls"] < spec.budget.max_tool_calls:
            counters["tool_calls"] += 1
            sb = tools.run_binary_in_isolated_sandbox(binary_path=p, store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, stdin_text="\n", timeout_sec=6.0)
            if sb.get("sandboxed") and (sb.get("stdout") or sb.get("stderr")):
                used_tools.append("docker_sandbox_exec")
                ev_ids.append(sb["evidence_id"])
                blobs.append((f"{art['name']} [docker_sandbox]", "pwn_sandbox_banner", sb["stdout"] or sb["stderr"]))

    return blobs, sorted(set(used_tools)), ev_ids, f"Pwn static/sandbox profile ({', '.join(sorted(set(used_tools))) or 'none'}) ran cleanly."


# ==============================================================================
# 6. LINUX ARTIFACT, SCOPED OSINT & PROGRAMMING MULTI-STAGE PIPELINE SOLVER
# ==============================================================================

def strat_linux_artifact_audit(
    spec: CTFChallengeSpec,
    inspection: dict[str, Any],
    store: CTFMemoryStore,
) -> tuple[list[tuple[str, str, str]], list[str], list[str], str]:
    blobs: list[tuple[str, str, str]] = []
    ev_ids: list[str] = []
    for art in (inspection.get("artifacts") or []):
        p = Path(art["path"])
        try:
            txt = p.read_bytes()[:65536].decode("utf-8", errors="ignore")
        except OSError:
            continue
        interesting = [
            ln.strip()
            for ln in txt.splitlines()
            if re.search(r"(?:FLAG|PASSWORD|SECRET|TOKEN|KEY|SUDO|NOPASSWD|CRON|/bin/(?:ba)?sh|base64|chmod\s+\+s)", ln, re.I)
        ]
        if interesting:
            joined = "\n".join(interesting[:40])
            ev = store.store_evidence(spec.challenge_id, "linux_artifact_findings", art["name"], joined[:4000])
            ev_ids.append(ev["evidence_id"])
            blobs.append((f"{art['name']} [linux_audit]", "linux_artifact_audit", joined))
    return blobs, ["python3:linux_audit"], ev_ids, f"Linux config/script audit extracted {len(blobs)} clue set(s)."


def strat_osint_artifact_correlate(
    spec: CTFChallengeSpec,
    inspection: dict[str, Any],
    store: CTFMemoryStore,
    tools: CTFToolSelector,
    task_id: str,
    sid: str,
    counters: dict[str, int],
) -> tuple[list[tuple[str, str, str]], list[str], list[str], str]:
    blobs: list[tuple[str, str, str]] = []
    used_tools: list[str] = ["python3:osint_metadata"]
    ev_ids: list[str] = []
    inv = tools.discover_tools()["tools"]

    for art in (inspection.get("artifacts") or []):
        p = Path(art["path"])
        if inv.get("exiftool", {}).get("installed") and counters["tool_calls"] < spec.budget.max_tool_calls:
            counters["tool_calls"] += 1
            er = tools.run_safe_tool(tool_name="exiftool", args=[str(p)], store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget, timeout_sec=8.0)
            if er.get("stdout"):
                used_tools.append("exiftool")
                ev_ids.append(er["evidence_id"])
                blobs.append((f"{art['name']} [exif_osint]", "osint_exif", er["stdout"]))
        try:
            txt = p.read_bytes()[:65536].decode("utf-8", errors="ignore")
            clues = re.findall(r"(?:https?://[^\s'\"<>]+|[A-Za-z0-9_.+-]+@[A-Za-z0-9-]+\.[A-Za-z0-9-.]+|@[A-Za-z0-9_]{3,30})", txt)
            if clues:
                c_blob = "\n".join(dict.fromkeys(clues[:30]))
                blobs.append((f"{art['name']} [osint_entities]", "osint_entity_extract", c_blob))
        except OSError:
            pass
    return blobs, sorted(set(used_tools)), ev_ids, f"Scoped OSINT metadata correlation found {len(blobs)} clue(s)."


def strat_prog_auto_pipeline_solver(
    node: Any,
    spec: CTFChallengeSpec,
    prior_blobs: list[tuple[str, str, str]],
    store: CTFMemoryStore,
) -> tuple[list[tuple[str, str, str]], list[str], list[str], str]:
    """Bounded BFS multi-transform decoder covering Base64/32/85/Hex/Decimal/Binary/Reverse/ROT13/URL."""
    blobs: list[tuple[str, str, str]] = []
    ev_ids: list[str] = []
    flag_pats = [re.compile(pat) for pat in (spec.flag_formats or [r"flag\{[^}\r\n]{3,128}\}"])]

    def _matches_flag(s: str) -> bool:
        return any(rx.search(s) for rx in flag_pats)

    def _next_transforms(s: str) -> list[tuple[str, str]]:
        cands: list[tuple[str, str]] = []
        st = s.strip()
        # 1. URL unquote
        if "%" in st:
            uq = urllib.parse.unquote(st)
            if uq != st and _is_printable(uq, 0.85):
                cands.append(("url", uq))
        # 2. Decimal ASCII bytes ("102 108 97 103 123 ...")
        dec_toks = re.findall(r"\b(\d{2,3})\b", st)
        if len(dec_toks) >= 6 and all(32 <= int(x) <= 126 for x in dec_toks[:80]):
            dstr = "".join(chr(int(x)) for x in dec_toks)
            cands.append(("dec_ascii", dstr))
        # 3. Binary 8-bit groups ("01100110 01101100 ...")
        bin_toks = re.findall(r"\b([01]{8})\b", st)
        if len(bin_toks) >= 6:
            bstr = "".join(chr(int(x, 2)) for x in bin_toks)
            if _is_printable(bstr, 0.85):
                cands.append(("bin8", bstr))
        # 4. Hex / Base64 / Base32 / Base85 / Ascii85
        d0 = node._try_b64_or_hex(st)
        if d0:
            cands.append(("b64_hex_b32", d0))
        if len(st) >= 12 and not _matches_flag(st):
            for label, fn in (("b85", base64.b85decode), ("a85", base64.a85decode)):
                try:
                    raw = fn(st.encode("ascii")).decode("utf-8", errors="strict")
                    if raw != st and _is_printable(raw, 0.88):
                        cands.append((label, raw))
                except Exception:
                    pass
        # 5. Reverse & ROT13
        rev = st[::-1]
        if _matches_flag(rev) or "{" in rev[-20:]:
            cands.append(("reverse", rev))
        r13 = codecs.decode(st, "rot_13")
        if _matches_flag(r13):
            cands.append(("rot13", r13))
        return cands

    visited: set[str] = set()
    for src, _, txt in prior_blobs[:10]:
        seeds = [txt.strip()] + re.findall(r"[A-Za-z0-9+/=_%\-!#$&*()@]{16,512}", txt)[:10]
        queue: list[tuple[str, list[str]]] = [(sd, []) for sd in seeds if sd]
        steps = 0
        while queue and steps < 120:
            cur, path = queue.pop(0)
            steps += 1
            if cur in visited or len(path) >= 6:
                continue
            visited.add(cur)
            for tname, nxt in _next_transforms(cur):
                npath = [*path, tname]
                if _matches_flag(nxt):
                    ev = store.store_evidence(spec.challenge_id, "prog_pipeline_solve", f"{src}:{'->'.join(npath)}", nxt[:2000])
                    ev_ids.append(ev["evidence_id"])
                    blobs.append((f"{src} [{'->'.join(npath)}]", f"prog_pipeline:{'->'.join(npath)}", nxt))
                    break
                if nxt not in visited and len(npath) < 5:
                    queue.append((nxt, npath))

    return blobs, ["python3:prog_pipeline"], ev_ids, f"Multi-stage transform BFS discovered {len(blobs)} candidate flag(s)."
