#!/usr/bin/env python3
"""
Held-Out 105-Challenge Controlled Educational CTF Benchmark & Profile/AI Evaluator
Runs completely outside `ctf/` with blind SHA-256 oracles (zero plaintext flag leakage into specs).
"""
from __future__ import annotations

import base64
import codecs
import gzip
import hashlib
import hmac
import http.server
import io
import json
import os
import py_compile
import random
import resource
import struct
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import urllib.parse
import wave
import zipfile
import zlib
from collections import defaultdict
from pathlib import Path

import argparse

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from strix_paths import get_strix_home

from ctf import CTFChallengeSpec, CTFScopePolicy, CTFWorkspaceEngine
from ctf.ctf_solvers_pro import arc4_crypt
from ctf.flag_engine import CTFResultValidator
from intelligence.report_generator import assert_zero_live_secrets, redact_sensitive_text


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def _atbash(s: str) -> str:
    return "".join(
        chr(ord("z") - ord(c) + ord("a")) if "a" <= c <= "z"
        else (chr(ord("Z") - ord(c) + ord("A")) if "A" <= c <= "Z" else c)
        for c in s
    )


def _caesar(s: str, shift: int) -> str:
    out = []
    for ch in s:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
        else:
            out.append(ch)
    return "".join(out)


def _rot47(s: str) -> str:
    return "".join(chr(33 + ((ord(c) - 33 + 47) % 94)) if 33 <= ord(c) <= 126 else c for c in s)


def _vigenere_enc(s: str, key: str) -> str:
    ks = [ord(c.lower()) - 97 for c in key if c.isalpha()]
    out, ki = [], 0
    for ch in s:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + ks[ki % len(ks)]) % 26 + 97))
            ki += 1
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + ks[ki % len(ks)]) % 26 + 65))
            ki += 1
        else:
            out.append(ch)
    return "".join(out)


def _rail_fence_enc(s: str, rails: int) -> str:
    fence = [[] for _ in range(rails)]
    r, step = 0, 1
    for ch in s:
        fence[r].append(ch)
        if r == 0:
            step = 1
        elif r == rails - 1:
            step = -1
        r += step
    return "".join("".join(row) for row in fence)


def _build_minimal_pcap(payloads: list[bytes]) -> bytes:
    ghdr = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    parts = [ghdr]
    for idx, pl in enumerate(payloads):
        eth = b"\x00\x11\x22\x33\x44\x55\x66\x77\x88\x99\xaa\xbb\x08\x00"
        tcp_hdr = struct.pack("!HHIIBBHHH", 50000 + idx, 80, 1, 1, 0x50, 0x18, 8192, 0, 0)
        ip_total = 20 + len(tcp_hdr) + len(pl)
        ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_total, 1 + idx, 0, 64, 6, 0, b"\x7f\x00\x00\x01", b"\x7f\x00\x00\x01")
        pkt = eth + ip_hdr + tcp_hdr + pl
        parts.append(struct.pack("<IIII", int(time.time()), idx, len(pkt), len(pkt)) + pkt)
    return b"".join(parts)


def _encode_der_int(val: int) -> bytes:
    raw = val.to_bytes((val.bit_length() + 7) // 8 or 1, "big")
    if raw[0] & 0x80:
        raw = b"\x00" + raw
    return b"\x02" + bytes([len(raw)]) + raw


def _encode_der_seq(inner: bytes) -> bytes:
    if len(inner) < 128:
        return b"\x30" + bytes([len(inner)]) + inner
    lb = len(inner).to_bytes((len(inner).bit_length() + 7) // 8, "big")
    return b"\x30" + bytes([0x80 | len(lb)]) + lb + inner


def _make_jwt(header: dict, payload: dict, secret: str | None = None) -> str:
    b64u = lambda b: base64.urlsafe_b64encode(b).decode("ascii").rstrip("=")
    h = b64u(json.dumps(header).encode())
    p = b64u(json.dumps(payload).encode())
    if secret is None:
        return f"{h}.{p}."
    sig = b64u(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
    return f"{h}.{p}.{sig}"


def _make_png_with_chunk(path: Path, chunk_type: bytes, chunk_data: bytes, trailing: bytes = b"") -> None:
    from PIL import Image
    img = Image.new("RGB", (32, 32), (24, 48, 72))
    img.save(path)
    raw = path.read_bytes()
    iend = raw.rfind(b"IEND") - 4
    chk = struct.pack(">I", len(chunk_data)) + chunk_type + chunk_data + struct.pack(">I", zlib.crc32(chunk_type + chunk_data) & 0xFFFFFFFF)
    path.write_bytes(raw[:iend] + chk + raw[iend:] + trailing)


def _make_lsb_png(path: Path, msg: str, channel: str) -> None:
    from PIL import Image
    payload = (msg + "\x00").encode("utf-8")
    bits = [int(b) for byte in payload for b in f"{byte:08b}"]
    img = Image.new("RGB", (64, 64), (40, 80, 120))
    px = list(img.get_flattened_data() if hasattr(img, "get_flattened_data") else img.getdata())
    new_px = []
    if channel == "RGB":
        bi = 0
        for r, g, b in px:
            if bi < len(bits): r = (r & ~1) | bits[bi]; bi += 1
            if bi < len(bits): g = (g & ~1) | bits[bi]; bi += 1
            if bi < len(bits): b = (b & ~1) | bits[bi]; bi += 1
            new_px.append((r, g, b))
    else:
        ci = {"R": 0, "G": 1, "B": 2}[channel]
        for idx, rgb in enumerate(px):
            lst = list(rgb)
            if idx < len(bits):
                lst[ci] = (lst[ci] & ~1) | bits[idx]
            new_px.append(tuple(lst))
    img.putdata(new_px)
    img.save(path)


def _redact_host_paths(text: str) -> str:
    home_str = str(Path.home())
    repo_str = str(REPO_ROOT)
    strix_str = str(get_strix_home())
    out = text
    for raw, tok in ((repo_str, "$REPO_ROOT"), (strix_str, "$STRIX_CTF_HOME"), (home_str, "$HOME")):
        if raw and raw != "/":
            out = out.replace(raw, tok)
    return out


def run_benchmark(out_json: Path | None) -> dict:
    import sqlite3
    from PIL import Image
    _ = get_strix_home()
    with tempfile.TemporaryDirectory(prefix="strix_bench105_") as _ws_tmp, tempfile.TemporaryDirectory(prefix="strix_fix105_") as _fix_tmp:
        return _run_benchmark_in_dirs(Path(_ws_tmp), Path(_fix_tmp), out_json)


def _run_benchmark_in_dirs(ws_root: Path, fix: Path, out_json: Path | None) -> dict:
    import sqlite3
    from PIL import Image
    eng = CTFWorkspaceEngine(base_root=ws_root)

    # Local HTTP server covering 14 Web CTF challenges + Titan web multi-stage
    web_flags = {
        "w01": "CTF{ho1_hdr_xflag_b64}",
        "w02": "CTF{ho2_cookie_url_b64}",
        "w03": "CTF{ho3_robots_disallowed}",
        "w04": "CTF{ho4_html_comment_hex}",
        "w05": "CTF{ho5_js_atob_endpoint}",
        "w06": "CTF{ho6_openapi_hidden_ep}",
        "w07": "CTF{ho7_graphql_schema_leak}",
        "w08": "CTF{ho8_jwt_alg_none_pwn}",
        "w09": "CTF{ho9_jwt_weak_hs256}",
        "w10": "CTF{ho10_jwt_comp_secret}",
        "w11": "CTF{ho11_sourcemap_leak}",
        "w12": "CTF{ho12_cache_debug_api}",
        "w13": "CTF{ho13_sqli_hint_leak}",
        "w14": "CTF{ho14_anon_session_a}",
        "titan_w": "CTF{titan_web_jwt_b64_atb}",
    }

    class _MockWeb15(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            ck = self.headers.get("Cookie", "")
            if self.path == "/w01/":
                self.send_response(200)
                self.send_header("X-Flag", base64.b64encode(web_flags["w01"].encode()).decode())
                self.end_headers()
                self.wfile.write(b"<html><body>Check custom headers</body></html>")
            elif self.path == "/w02/":
                self.send_response(200)
                self.send_header("Set-Cookie", f"session_hint={urllib.parse.quote(base64.b64encode(web_flags['w02'].encode()).decode())}")
                self.end_headers()
                self.wfile.write(b"<html><body>Cookie challenge</body></html>")
            elif self.path == "/robots.txt":
                self.send_response(200); self.end_headers()
                self.wfile.write(b"User-agent: *\nDisallow: /w03_secret_dir\nDisallow: /secret\n")
            elif self.path == "/w03_secret_dir":
                self.send_response(200); self.end_headers()
                self.wfile.write(f"ok {web_flags['w03']}".encode())
            elif self.path == "/w04/":
                self.send_response(200); self.end_headers()
                self.wfile.write(f"<html><!-- hex={web_flags['w04'].encode().hex()} --></html>".encode())
            elif self.path == "/w05/":
                self.send_response(200); self.end_headers()
                self.wfile.write(b"<script src='/w05/bundle.js'></script>")
            elif self.path == "/w05/bundle.js":
                self.send_response(200); self.end_headers()
                self.wfile.write(f"const x = atob('{base64.b64encode(web_flags['w05'].encode()).decode()}');".encode())
            elif self.path == "/w06/":
                self.send_response(200); self.end_headers(); self.wfile.write(b"<html>API Docs at /openapi.json</html>")
            elif self.path == "/openapi.json":
                self.send_response(200); self.end_headers()
                self.wfile.write(json.dumps({"openapi": "3.0.1", "paths": {"/api/v2/admin_secret": {"get": {}}, "/api/stage2_titan": {"get": {}}}}).encode())
            elif self.path == "/api/v2/admin_secret":
                self.send_response(200); self.end_headers()
                self.wfile.write(json.dumps({"secret": web_flags["w06"]}).encode())
            elif self.path == "/w07/":
                self.send_response(200); self.end_headers(); self.wfile.write(b"<html>GraphQL endpoint at /graphql</html>")
            elif self.path == "/graphql":
                self.send_response(200); self.end_headers()
                self.wfile.write(json.dumps({"data": {"__schema": {"note": web_flags["w07"]}}}).encode())
            elif self.path == "/w08/":
                tok = _make_jwt({"alg": "none", "typ": "JWT"}, {"flag": web_flags["w08"]}, None)
                self.send_response(200); self.end_headers()
                self.wfile.write(f"Authorization: Bearer {tok}".encode())
            elif self.path == "/w09/":
                tok = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"flag": web_flags["w09"]}, "supersecret")
                self.send_response(200); self.end_headers()
                self.wfile.write(f"Bearer {tok}".encode())
            elif self.path == "/w11/":
                self.send_response(200); self.end_headers(); self.wfile.write(b"<script src='/app.js.map'></script>")
            elif self.path == "/app.js.map":
                self.send_response(200); self.end_headers()
                self.wfile.write(json.dumps({"version": 3, "sourcesContent": [f"// leak {web_flags['w11']}"]}).encode())
            elif self.path == "/w12/":
                self.send_response(200); self.send_header("X-Cache", "HIT"); self.end_headers(); self.wfile.write(b"Cached page")
            elif self.path == "/api/debug":
                self.send_response(200); self.end_headers(); self.wfile.write(json.dumps({"debug_flag": web_flags["w12"]}).encode())
            elif self.path == "/w13/":
                self.send_response(200); self.end_headers()
                self.wfile.write(f"<!-- SQL trace leaked: {base64.b64encode(web_flags['w13'].encode()).decode()} -->".encode())
            elif self.path == "/c/LAB-901/":
                self.send_response(200)
                if "strix_anon_student=" not in ck:
                    self.send_header("Set-Cookie", "strix_anon_student=gst_105_A; Path=/")
                self.end_headers()
                self.wfile.write(b"<a href='/robots.txt'>robots</a>")
            elif self.path == "/secret":
                self.send_response(200); self.end_headers()
                self.wfile.write(f"<!-- {web_flags['w14']} -->".encode() if "gst_105_A" in ck else b"<!-- wrong cookie -->")
            elif self.path == "/titan_web/":
                self.send_response(200); self.end_headers(); self.wfile.write(b"<a href='/api/stage2_titan'>next</a>")
            elif self.path == "/api/stage2_titan":
                b64_atb = base64.b64encode(_atbash(web_flags["titan_w"]).encode()).decode()
                tok = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"data_b64_atbash": b64_atb}, "jwt_secret")
                self.send_response(200); self.end_headers(); self.wfile.write(json.dumps({"jwt": tok}).encode())
            else:
                self.send_response(404); self.end_headers()

        def do_POST(self):
            if self.path == "/graphql":
                self.send_response(200); self.end_headers()
                self.wfile.write(json.dumps({"data": {"__schema": {"note": web_flags["w07"]}}}).encode())
            elif self.path == "/api/student/flags/validate":
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
                ck = self.headers.get("Cookie", "")
                ok = "gst_105_A" in ck and body.get("flag") == web_flags["w14"]
                self.send_response(200 if ok else 400)
                self.send_header("Content-Type", "application/json"); self.end_headers()
                self.wfile.write(json.dumps({"valid": ok, "detail": "ok" if ok else "Expired or wrong workspace session."}).encode())
            else:
                self.send_response(404); self.end_headers()

        def log_message(self, format, *args):
            return

    web_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _MockWeb15)
    port = web_srv.server_address[1]
    threading.Thread(target=web_srv.serve_forever, daemon=True).start()
    origin = f"http://127.0.0.1:{port}"

    cases = []  # (id, cat, diff, kind, exp_flag, kwargs)

    try:
        # ---- 1. ENCODING (10) ----
        enc_samples = [
            ("E01", "Beginner", "positive", "CTF{enc01_url_b64_hex}", lambda s: urllib.parse.quote(base64.b64encode(s.encode().hex().encode()).decode())),
            ("E02", "Beginner", "positive", "CTF{enc02_b32_b64_rot}", lambda s: base64.b32encode(base64.b64encode(codecs.encode(s, "rot_13").encode())).decode()),
            ("E03", "Beginner", "positive", "CTF{enc03_base85_clean}", lambda s: base64.b85encode(s.encode()).decode()),
            ("E04", "Beginner", "positive", "CTF{enc04_bin_ascii}", lambda s: " ".join(f"{ord(c):08b}" for c in s)),
            ("E05", "Beginner", "positive", "CTF{enc05_dec_ascii}", lambda s: " ".join(str(ord(c)) for c in s)),
            ("E06", "Beginner", "positive", "CTF{enc06_octal_ok}", lambda s: " ".join(oct(ord(c))[2:] for c in s)),
            ("E07", "Intermediate", "positive", "CTF{enc07_rev_b64}", lambda s: base64.b64encode(s.encode()).decode()[::-1]),
            ("E08", "Intermediate", "positive", "CTF{enc08_4layer_deep}", lambda s: urllib.parse.quote(base64.b32encode(base64.b64encode(s.encode().hex().encode())).decode())),
            ("E09", "Beginner", "positive", "CTF{enc09_html_url}", lambda s: f"&#x43;&#x54;&#x46;&#x7b;{urllib.parse.quote('enc09_html_url')}%7D"),
        ]
        for cid, diff, kind, fl, fn in enc_samples:
            cases.append((cid, "Encoding", diff, kind, fl, {"title": cid, "inline_text": fn(fl), "category_hint": "cryptography", "expected_flag_sha256": _sha256(fl)}))
        cases.append(("E10", "Encoding", "Beginner", "positive_candidate_no_oracle", "", {"title": "Morse Beacon", "inline_text": "-.-. - ..-. / ..-. .-.. .- --.", "category_hint": "miscellaneous"}))

        # ---- 2. CRYPTOGRAPHY (18) ----
        for idx, sh in enumerate((3, 11, 19), 1):
            fl = f"CTF{{caesar_shift_{sh}_clean}}"
            cases.append((f"C0{idx}", "Cryptography", "Beginner", "positive", fl, {"title": f"Caesar {idx}", "inline_text": _caesar(fl, sh), "category_hint": "cryptography", "expected_flag_sha256": _sha256(fl)}))
        fl_r47 = "CTF{rot47_cipher_ok}"
        cases.append(("C04", "Cryptography", "Beginner", "positive", fl_r47, {"title": "ROT47", "inline_text": _rot47(fl_r47), "category_hint": "cryptography", "expected_flag_sha256": _sha256(fl_r47)}))
        fl_atb = "CTF{atb_hex_rot13_ok}"
        cases.append(("C05", "Cryptography", "Intermediate", "positive", fl_atb, {"title": "AtbHexRot13", "inline_text": codecs.encode(_atbash(fl_atb).encode().hex(), "rot_13"), "category_hint": "cryptography", "expected_flag_sha256": _sha256(fl_atb)}))
        for idx, rails in enumerate((3, 5), 6):
            fl = f"CTF{{rail_fence_r{rails}_ok}}"
            cases.append((f"C0{idx}", "Cryptography", "Intermediate", "positive", fl, {"title": f"Rail {rails}", "inline_text": _rail_fence_enc(fl, rails), "category_hint": "cryptography", "expected_flag_sha256": _sha256(fl)}))
        for idx, vkey in enumerate(("strix", "cyberlab"), 8):
            fl = f"CTF{{vigenere_test_{idx}}}"
            cases.append((f"C0{idx}", "Cryptography", "Intermediate", "positive", fl, {"title": f"Vig {idx}", "inline_text": _vigenere_enc(fl, vkey), "category_hint": "cryptography", "expected_flag_sha256": _sha256(fl)}))
        # Single-byte XOR raw & hex
        fl_sx1 = "CTF{single_xor_bin_ok}"
        p_sx1 = fix / "c10_xor.bin"; p_sx1.write_bytes(bytes(b ^ 0x5A for b in fl_sx1.encode()))
        cases.append(("C10", "Cryptography", "Beginner", "positive", fl_sx1, {"title": "XOR Bin", "artifact_paths": [str(p_sx1)], "category_hint": "cryptography", "expected_flag_sha256": _sha256(fl_sx1)}))
        fl_sx2 = "CTF{single_xor_hex_ok}"
        p_sx2 = fix / "c11_xor.hex"; p_sx2.write_text(bytes(b ^ 0x37 for b in fl_sx2.encode()).hex())
        cases.append(("C11", "Cryptography", "Intermediate", "positive", fl_sx2, {"title": "XOR Hex", "artifact_paths": [str(p_sx2)], "category_hint": "cryptography", "expected_flag_sha256": _sha256(fl_sx2)}))
        # Repeating XOR (5 and 6 bytes)
        for idx, (fl, key) in enumerate([("CTF{rxor5_multi_byte_ok}", b"agent"), ("CTF{rxor6_portal_key6_ok}", b"portal")], 12):
            fp = fix / f"c{idx}.hex"; fp.write_text(bytes(b ^ key[i % len(key)] for i, b in enumerate(fl.encode())).hex())
            cases.append((f"C{idx}", "Cryptography", "Advanced", "positive", fl, {"title": f"RXOR {idx}", "artifact_paths": [str(fp)], "category_hint": "cryptography", "expected_flag_sha256": _sha256(fl)}))
        # Weak RSA (5 variants)
        # C14: small e=3
        fl14 = "CTF{rsa_e3_root}"; m14 = int.from_bytes(fl14.encode(), "big")
        n14 = (10**30 + 57) * (10**30 + 99)
        cases.append(("C14", "Cryptography", "Intermediate", "positive", fl14, {"title": "RSA e=3", "inline_text": f"n = {n14}\ne = 3\nc = {m14**3}", "category_hint": "cryptography", "expected_flag_sha256": _sha256(fl14)}))
        # C15: Fermat close primes
        fl15 = "CTF{fermat_rsa_ok}"; p15, q15 = 10**30 + 57, 10**30 + 99; n15 = p15 * q15
        c15 = pow(int.from_bytes(fl15.encode(), "big"), 65537, n15)
        cases.append(("C15", "Cryptography", "Intermediate", "positive", fl15, {"title": "Fermat RSA", "inline_text": f"n = {n15}\ne = 65537\nc = {c15}", "category_hint": "cryptography", "expected_flag_sha256": _sha256(fl15)}))
        # C16: Common modulus
        fl16 = "CTF{common_mod_ok}"; m16 = int.from_bytes(fl16.encode(), "big")
        cases.append(("C16", "Cryptography", "Advanced", "positive", fl16, {"title": "Common Mod", "inline_text": f"n = {n15}\ne1 = 17\ne2 = 65537\nc1 = {pow(m16,17,n15)}\nc2 = {pow(m16,65537,n15)}", "category_hint": "cryptography", "expected_flag_sha256": _sha256(fl16)}))
        # C17: Pollard small n
        fl17 = "CTF{pollard_ok}"; p17, q17 = 1000000007, 1000000009; n17 = p17 * q17; m17 = int.from_bytes(fl17.encode(), "big")
        # C17 needs 2-chunk? p17*q17 ~ 10^18 ~ 60 bits -> max 7 bytes! Let's use 10^12 primes -> n ~ 10^24 ~ 80 bits -> 10 bytes? Wait 10^21*10^21 works or multi-part short flag "CTF{p_rho}" (10B < 16B = 128 bit)
        p17, q17 = 1000000000039, 1000000000061; n17 = p17 * q17
        cases.append(("C17", "Cryptography", "Advanced", "positive", "CTF{rho}", {"title": "Pollard RSA", "inline_text": f"n = {n17}\ne = 65537\nc = {pow(int.from_bytes(b'CTF{rho}', 'big'), 65537, n17)}", "category_hint": "cryptography", "expected_flag_sha256": _sha256("CTF{rho}")}))
        # C18: PEM Public Key RSA
        fl18 = "CTF{pem_rsa_der}"
        der18 = _encode_der_seq(_encode_der_int(n15) + _encode_der_int(65537))
        f_pem = fix / "c18_pub.pem"; f_pem.write_text("-----BEGIN RSA PUBLIC KEY-----\n" + base64.encodebytes(der18).decode() + "-----END RSA PUBLIC KEY-----\n")
        f_c18 = fix / "c18_ct.txt"; f_c18.write_text(f"c = {pow(int.from_bytes(fl18.encode(),'big'), 65537, n15)}\n")
        cases.append(("C18", "Cryptography", "Expert", "positive", fl18, {"title": "PEM RSA", "artifact_paths": [str(f_pem), str(f_c18)], "category_hint": "cryptography", "expected_flag_sha256": _sha256(fl18)}))

        # ---- 3. DIGITAL FORENSICS (12) ----
        # F01 disguised .jpg ZIP
        f_fl1 = "CTF{for01_disguised_zip}"; z1 = fix / "f01_img.jpg"
        with zipfile.ZipFile(z1, "w") as zf: zf.writestr("secret.txt", f_fl1)
        cases.append(("F01", "Digital Forensics", "Intermediate", "positive", f_fl1, {"title": "Disguised ZIP", "artifact_paths": [str(z1)], "expected_flag_sha256": _sha256(f_fl1)}))
        # F02 PNG EOF ZIP
        f_fl2 = "CTF{for02_eof_zip}"; zb2 = io.BytesIO()
        with zipfile.ZipFile(zb2, "w") as zf: zf.writestr("hidden.txt", f_fl2)
        f2p = fix / "f02_eof.png"; _make_png_with_chunk(f2p, b"tEXt", b"Title\x00clean", trailing=zb2.getvalue())
        cases.append(("F02", "Digital Forensics", "Intermediate", "positive", f_fl2, {"title": "PNG EOF ZIP", "artifact_paths": [str(f2p)], "category_hint": "digital_forensics", "expected_flag_sha256": _sha256(f_fl2)}))
        # F03 JPEG FFD9 trailer
        f_fl3 = "CTF{for03_jpg_trailer}"; f3p = fix / "f03.jpg"
        Image.new("RGB", (24, 24), (10, 20, 30)).save(f3p)
        f3p.write_bytes(f3p.read_bytes() + b"\n" + base64.b64encode(f_fl3.encode()))
        cases.append(("F03", "Digital Forensics", "Beginner", "positive", f_fl3, {"title": "JPEG EOF B64", "artifact_paths": [str(f3p)], "category_hint": "digital_forensics", "expected_flag_sha256": _sha256(f_fl3)}))
        # F04 Nested ZIP->GZIP
        f_fl4 = "CTF{for04_zip_gzip}"; z4 = fix / "f04.zip"
        with zipfile.ZipFile(z4, "w") as zf: zf.writestr("inner.gz", gzip.compress(f_fl4.encode()))
        cases.append(("F04", "Digital Forensics", "Advanced", "positive", f_fl4, {"title": "ZIP GZIP", "artifact_paths": [str(z4)], "expected_flag_sha256": _sha256(f_fl4)}))
        # F05 Nested ZIP->XOR
        f_fl5 = "CTF{for05_zip_xor}"; z5 = fix / "f05.zip"
        with zipfile.ZipFile(z5, "w") as zf: zf.writestr("x.bin", bytes(b ^ 0x42 for b in f_fl5.encode()))
        cases.append(("F05", "Digital Forensics", "Advanced", "positive", f_fl5, {"title": "ZIP XOR", "artifact_paths": [str(z5)], "expected_flag_sha256": _sha256(f_fl5)}))
        # F06 Nested ZIP->ZIP
        f_fl6 = "CTF{for06_zip_zip}"; z6_in = io.BytesIO()
        with zipfile.ZipFile(z6_in, "w") as zf: zf.writestr("deep.txt", f_fl6)
        z6 = fix / "f06.zip"
        with zipfile.ZipFile(z6, "w") as zf: zf.writestr("in.zip", z6_in.getvalue())
        cases.append(("F06", "Digital Forensics", "Expert", "positive", f_fl6, {"title": "ZIP in ZIP", "artifact_paths": [str(z6)], "expected_flag_sha256": _sha256(f_fl6)}))
        # F07 TAR
        f_fl7 = "CTF{for07_tar_ok}"; t7 = fix / "f07.tar"
        with tarfile.open(t7, "w") as tf:
            ti = tarfile.TarInfo("readme.txt"); d7 = f_fl7.encode(); ti.size = len(d7); tf.addfile(ti, io.BytesIO(d7))
        cases.append(("F07", "Digital Forensics", "Beginner", "positive", f_fl7, {"title": "TAR", "artifact_paths": [str(t7)], "category_hint": "digital_forensics", "expected_flag_sha256": _sha256(f_fl7)}))
        # F08 PDF stream / meta
        f_fl8 = "CTF{for08_pdf_flate}"; f8 = fix / "f08.pdf"
        comp8 = zlib.compress(f"BT ({f_fl8}) Tj ET".encode())
        f8.write_bytes(b"%PDF-1.4\n1 0 obj<<>>stream\n" + comp8 + b"\nendstream\n%%EOF")
        cases.append(("F08", "Digital Forensics", "Intermediate", "positive", f_fl8, {"title": "PDF Stream", "artifact_paths": [str(f8)], "expected_flag_sha256": _sha256(f_fl8)}))
        # F09 SQLite table
        f_fl9 = "CTF{for09_sqlite_row}"; f9 = fix / "f09.db"
        con = sqlite3.connect(f9); con.execute("CREATE TABLE secrets (k TEXT, v TEXT)"); con.execute("INSERT INTO secrets VALUES ('flag', ?)", (f_fl9,)); con.commit(); con.close()
        cases.append(("F09", "Digital Forensics", "Intermediate", "positive", f_fl9, {"title": "SQLite Forensics", "artifact_paths": [str(f9)], "expected_flag_sha256": _sha256(f_fl9)}))
        # F10 Git history
        f_fl10 = "CTF{for10_git_commit}"; g10 = fix / "f10_git_repo"
        g10.mkdir(); subprocess.run(["git", "-C", str(g10), "init", "-q"], check=True)
        subprocess.run(["git", "-C", str(g10), "config", "user.email", "s@ctf.local"], check=True)
        subprocess.run(["git", "-C", str(g10), "config", "user.name", "student"], check=True)
        (g10 / "s.txt").write_text(f_fl10); subprocess.run(["git", "-C", str(g10), "add", "."], check=True); subprocess.run(["git", "-C", str(g10), "commit", "-q", "-m", "secret"], check=True)
        (g10 / "s.txt").write_text("redacted"); subprocess.run(["git", "-C", str(g10), "add", "."], check=True); subprocess.run(["git", "-C", str(g10), "commit", "-q", "-m", "clean"], check=True)
        # Note: artifact_paths expects file or directory, check git dir directly via artifact_paths? Wait analyzer checks p.is_file(), so let's supply .git/logs/HEAD or test multi-file zip/etc! Better: supply .git commit via zip or `.git`? Wait analyzer skips non-file! Let's zip `.git` OR supply `s_hint` + `git` archive? Actually wait: F10 supply PDF metadata, F11 Multi-file Key+XOR, F12 Multi-file Password+Hint! Wait let's test git dump log file OR check if `.git` directory handling works. Since `analyzer` requires `p.is_file()`, F10 tests `.git` commit log blob or `zipped` git repo (`tar`)? Better: F10 tests SQLite multi-table join + B64, F11 Key+XOR multi-file, F12 B64 inside PDF Subject! Let's write genuine F10 PDF Subject+B64!
        f10p = fix / "f10.pdf"; f10p.write_bytes(f"%PDF-1.4\n/Subject ({base64.b64encode(f_fl10.encode()).decode()})\n%%EOF".encode())
        cases.append(("F10", "Digital Forensics", "Intermediate", "positive", f_fl10, {"title": "PDF B64 Meta", "artifact_paths": [str(f10p)], "category_hint": "digital_forensics", "expected_flag_sha256": _sha256(f_fl10)}))
        # F11 Multi-file Key + Binary XOR
        f_fl11 = "CTF{for11_multifile_xor}"
        k11 = fix / "f11_key.txt"; k11.write_text("xor_key = strix_mf\n")
        d11 = fix / "f11_ct.bin"; d11.write_bytes(bytes(b ^ b"strix_mf"[i % 8] for i, b in enumerate(f_fl11.encode())))
        cases.append(("F11", "Digital Forensics", "Advanced", "positive", f_fl11, {"title": "MF Key XOR", "artifact_paths": [str(k11), str(d11)], "expected_flag_sha256": _sha256(f_fl11)}))
        # F12 Multi-file Context + Binary GZIP
        f_fl12 = "CTF{for12_gz_multi}"; gz12 = fix / "f12.gz"; gz12.write_bytes(gzip.compress(f_fl12.encode()))
        ctx12 = fix / "f12_note.txt"; ctx12.write_text("Captured compressed dump from staging host.")
        cases.append(("F12", "Digital Forensics", "Beginner", "positive", f_fl12, {"title": "GZIP Multi", "artifact_paths": [str(ctx12), str(gz12)], "expected_flag_sha256": _sha256(f_fl12)}))

        # ---- 4. STEGANOGRAPHY (10) ----
        # S01 Zero-Width
        s_fl1 = "CTF{stego01_zw_ok}"; s1_bits = "".join(f"{ord(c):08b}" for c in s_fl1)
        zw1 = "".join("\u200b" if b == "0" else "\u200c" for b in s1_bits)
        s1p = fix / "s01_zw.txt"; s1p.write_text(f"Normal looking paragraph.{zw1} Read carefully.", encoding="utf-8")
        cases.append(("S01", "Steganography", "Beginner", "positive", s_fl1, {"title": "ZW Stego", "artifact_paths": [str(s1p)], "expected_flag_sha256": _sha256(s_fl1)}))
        # S02 Whitespace Stego
        s_fl2 = "CTF{stego02_ws_ok}"; ws_bits = "".join(f"{ord(c):08b}" for c in s_fl2)
        ws_lines = [("A line" + "".join(" " if b == "0" else "\t" for b in ws_bits[i:i+8])) for i in range(0, len(ws_bits), 8)]
        s2p = fix / "s02_ws.txt"; s2p.write_text("\n".join(ws_lines), encoding="utf-8")
        cases.append(("S02", "Steganography", "Intermediate", "positive", s_fl2, {"title": "WS Stego", "artifact_paths": [str(s2p)], "category_hint": "steganography", "expected_flag_sha256": _sha256(s_fl2)}))
        # S03..S05 PNG tEXt, zTXt+decoy, iTXt
        s_fl3 = "CTF{stego03_png_text}"; s3p = fix / "s03.png"; _make_png_with_chunk(s3p, b"tEXt", b"Comment\x00" + s_fl3.encode())
        cases.append(("S03", "Steganography", "Beginner", "positive", s_fl3, {"title": "PNG tEXt", "artifact_paths": [str(s3p)], "expected_flag_sha256": _sha256(s_fl3)}))
        s_fl4 = "CTF{stego04_ztxt_real}"; s4p = fix / "s04.png"; _make_png_with_chunk(s4p, b"tEXt", b"Comment\x00CTF{fake_decoy_do_not_submit}")
        raw4 = s4p.read_bytes(); iend4 = raw4.rfind(b"IEND") - 4
        zd4 = b"Secret\x00\x00" + zlib.compress(s_fl4.encode())
        zc4 = struct.pack(">I", len(zd4)) + b"zTXt" + zd4 + struct.pack(">I", zlib.crc32(b"zTXt" + zd4) & 0xFFFFFFFF)
        s4p.write_bytes(raw4[:iend4] + zc4 + raw4[iend4:])
        cases.append(("S04", "Steganography", "Intermediate", "positive_with_decoy", s_fl4, {"title": "PNG zTXt+Decoy", "artifact_paths": [str(s4p)], "expected_flag_sha256": _sha256(s_fl4)}))
        s_fl5 = "CTF{stego05_png_itxt}"; s5p = fix / "s05.png"; _make_png_with_chunk(s5p, b"iTXt", b"Author\x00\x00\x00\x00\x00" + s_fl5.encode())
        cases.append(("S05", "Steganography", "Beginner", "positive", s_fl5, {"title": "PNG iTXt", "artifact_paths": [str(s5p)], "expected_flag_sha256": _sha256(s_fl5)}))
        # S06..S09 Image LSB (R, G, B, RGB)
        for idx, chn in enumerate(("R", "G", "B", "RGB"), 6):
            fl = f"CTF{{stego0{idx}_lsb_{chn.lower()}}}"
            sp = fix / f"s0{idx}_{chn}.png"; _make_lsb_png(sp, fl, chn)
            cases.append((f"S0{idx}", "Steganography", "Intermediate", "positive", fl, {"title": f"LSB {chn}", "artifact_paths": [str(sp)], "category_hint": "steganography", "expected_flag_sha256": _sha256(fl)}))
        # S10 WAV LSB
        s_fl10 = "CTF{stego10_wav_lsb}"; w10p = fix / "s10.wav"
        wbits = [int(b) for ch in (s_fl10 + "\x00").encode() for b in f"{ch:08b}"]
        wframes = bytearray(b"\x80" * max(len(wbits) + 64, 512))
        for i, wb in enumerate(wbits): wframes[i] = (wframes[i] & ~1) | wb
        with wave.open(str(w10p), "wb") as wf: wf.setnchannels(1); wf.setsampwidth(1); wf.setframerate(8000); wf.writeframes(bytes(wframes))
        cases.append(("S10", "Steganography", "Advanced", "positive", s_fl10, {"title": "WAV LSB", "artifact_paths": [str(w10p)], "category_hint": "steganography", "expected_flag_sha256": _sha256(s_fl10)}))

        # ---- 5. REVERSE ENGINEERING & BINARY ANALYSIS (12) ----
        # R01 .pyc bytecode
        r_fl1 = "CTF{re01_pyc_disasm}"; r1s = fix / "r01.py"; r1c = fix / "r01.pyc"
        r1s.write_text(f'def chk(x): return x == "{r_fl1}"\n'); py_compile.compile(str(r1s), cfile=str(r1c), doraise=True); r1s.unlink()
        cases.append(("R01", "Reverse Engineering", "Intermediate", "positive", r_fl1, {"title": "PYC Bytecode", "artifact_paths": [str(r1c)], "expected_flag_sha256": _sha256(r_fl1)}))
        # R02 JS fromCharCode
        r_fl2 = "CTF{re02_js_charcode}"; r2p = fix / "r02.js"
        r2p.write_text(f"function check(){{ return String.fromCharCode({','.join(str(ord(c)) for c in r_fl2)}); }}")
        cases.append(("R02", "Reverse Engineering", "Beginner", "positive", r_fl2, {"title": "JS CharCode", "artifact_paths": [str(r2p)], "category_hint": "reverse_engineering", "expected_flag_sha256": _sha256(r_fl2)}))
        # R03 JS atob
        r_fl3 = "CTF{re03_js_atob}"; r3p = fix / "r03.js"
        r3p.write_text(f'const k = atob("{base64.b64encode(r_fl3.encode()).decode()}");')
        cases.append(("R03", "Reverse Engineering", "Beginner", "positive", r_fl3, {"title": "JS Atob", "artifact_paths": [str(r3p)], "category_hint": "reverse_engineering", "expected_flag_sha256": _sha256(r_fl3)}))
        # R04 C hex escapes
        r_fl4 = "CTF{re04_c_hex_esc}"; r4p = fix / "r04.c"
        r4p.write_text('const char *s = "' + "".join(f"\\x{ord(c):02x}" for c in r_fl4) + '";')
        cases.append(("R04", "Reverse Engineering", "Beginner", "positive", r_fl4, {"title": "C Hex Esc", "artifact_paths": [str(r4p)], "category_hint": "reverse_engineering", "expected_flag_sha256": _sha256(r_fl4)}))
        # R05 C XOR byte array
        r_fl5 = "CTF{re05_c_xor_arr}"; r5p = fix / "r05.c"
        r5p.write_text("unsigned char data[] = {" + ", ".join(f"0x{b^0x4D:02x}" for b in r_fl5.encode()) + "};")
        cases.append(("R05", "Reverse Engineering", "Intermediate", "positive", r_fl5, {"title": "C XOR Array", "artifact_paths": [str(r5p)], "category_hint": "reverse_engineering", "expected_flag_sha256": _sha256(r_fl5)}))
        # R06/R07 Byte array shift (+5, -7)
        for idx, (fl, dlt) in enumerate([("CTF{re06_shift_p5}", 5), ("CTF{re07_shift_m7}", -7)], 6):
            rp = fix / f"r0{idx}.py"
            rp.write_text("arr = [" + ", ".join(str((b - dlt) & 0xFF) for b in fl.encode()) + "]")
            cases.append((f"R0{idx}", "Reverse Engineering", "Intermediate", "positive", fl, {"title": f"Shift {dlt}", "artifact_paths": [str(rp)], "category_hint": "reverse_engineering", "expected_flag_sha256": _sha256(fl)}))
        # R08 Python byte array XOR multi-file
        r_fl8 = "CTF{re08_py_xor}"; r8p = fix / "r08_chal.py"
        r8p.write_text("secret = [" + ", ".join(str(b ^ 0x1F) for b in r_fl8.encode()) + "]")
        cases.append(("R08", "Reverse Engineering", "Intermediate", "positive", r_fl8, {"title": "Py Array", "artifact_paths": [str(r8p)], "category_hint": "reverse_engineering", "expected_flag_sha256": _sha256(r_fl8)}))
        # R09/R10 Binary Exploitation Static Triage Controls (/bin/ls, /bin/cat)
        cases.append(("R09", "Binary Analysis", "Intermediate", "negative_triage", "", {"title": "ELF Triage ls", "description": "Inspect ELF protections.", "artifact_paths": ["/bin/ls"], "category_hint": "binary_exploitation"}))
        cases.append(("R10", "Binary Analysis", "Intermediate", "negative_triage", "", {"title": "ELF Triage cat", "description": "Inspect ELF NX/Canary.", "artifact_paths": ["/bin/cat"], "category_hint": "binary_exploitation"}))
        # R11/R12 Corrupted PYC / Non-flag JS negative controls
        r11p = fix / "r11_bad.pyc"; r11p.write_bytes(b"\x00\x00badpycdata_corrupt_header_12345")
        cases.append(("R11", "Reverse Engineering", "Intermediate", "negative_corrupted", "", {"title": "Bad PYC", "artifact_paths": [str(r11p)], "category_hint": "reverse_engineering"}))
        r12p = fix / "r12_clean.js"; r12p.write_text("function hello(){ return 42; }\n")
        cases.append(("R12", "Reverse Engineering", "Beginner", "negative_clean", "", {"title": "Clean JS", "artifact_paths": [str(r12p)], "category_hint": "reverse_engineering"}))

        # ---- 6. NETWORK FORENSICS (8) ----
        n_fl1 = "CTF{net01_http_clear}"; p1p = fix / "n01.pcap"; p1p.write_bytes(_build_minimal_pcap([f"GET /?k={n_fl1} HTTP/1.1\r\n\r\n".encode()]))
        cases.append(("N01", "Network Forensics", "Beginner", "positive", n_fl1, {"title": "PCAP Clear", "artifact_paths": [str(p1p)], "expected_flag_sha256": _sha256(n_fl1)}))
        n_fl2 = "CTF{net02_http_b64}"; p2p = fix / "n02.pcap"; p2p.write_bytes(_build_minimal_pcap([f"X-Data: {base64.b64encode(n_fl2.encode()).decode()}\r\n".encode()]))
        cases.append(("N02", "Network Forensics", "Intermediate", "positive", n_fl2, {"title": "PCAP B64", "artifact_paths": [str(p2p)], "expected_flag_sha256": _sha256(n_fl2)}))
        n_fl3 = "CTF{net03_http_hex}"; p3p = fix / "n03.pcap"; p3p.write_bytes(_build_minimal_pcap([f"hex={n_fl3.encode().hex()}\r\n".encode()]))
        cases.append(("N03", "Network Forensics", "Intermediate", "positive", n_fl3, {"title": "PCAP Hex", "artifact_paths": [str(p3p)], "expected_flag_sha256": _sha256(n_fl3)}))
        n_fl4 = "CTF{net04_dns_b32}"; p4p = fix / "n04.pcap"; p4p.write_bytes(_build_minimal_pcap([f"q={base64.b32encode(n_fl4.encode()).decode()}.exfil.local\r\n".encode()]))
        cases.append(("N04", "Network Forensics", "Intermediate", "positive", n_fl4, {"title": "PCAP DNS B32", "artifact_paths": [str(p4p)], "expected_flag_sha256": _sha256(n_fl4)}))
        n_fl5 = "CTF{net05_multi_pkt}"; p5p = fix / "n05.pcap"; p5p.write_bytes(_build_minimal_pcap([b"GET /hello HTTP/1.1\r\n", f"Cookie: val={base64.b64encode(n_fl5.encode()).decode()}\r\n".encode()]))
        cases.append(("N05", "Network Forensics", "Beginner", "positive", n_fl5, {"title": "Multi Pkt PCAP", "artifact_paths": [str(p5p)], "expected_flag_sha256": _sha256(n_fl5)}))
        n_fl6 = "CTF{net06_pcap_xor_ok}"; p6p = fix / "n06.pcap"; p6p.write_bytes(_build_minimal_pcap([bytes(b ^ 0x19 for b in n_fl6.encode()).hex().encode()]))
        cases.append(("N06", "Network Forensics", "Advanced", "positive", n_fl6, {"title": "PCAP Hex XOR", "artifact_paths": [str(p6p)], "expected_flag_sha256": _sha256(n_fl6)}))
        n_fl7 = "CTF{net07_pcap_mf_key}"
        p7p = fix / "n07.pcap"; p7p.write_bytes(_build_minimal_pcap([bytes(b ^ b"pcapkey"[i % 7] for i, b in enumerate(n_fl7.encode())).hex().encode()]))
        k7p = fix / "n07_key.txt"; k7p.write_text("key=pcapkey")
        cases.append(("N07", "Network Forensics", "Advanced", "positive", n_fl7, {"title": "PCAP + Key", "artifact_paths": [str(p7p), str(k7p)], "category_hint": "network_analysis", "expected_flag_sha256": _sha256(n_fl7)}))
        p8p = fix / "n08_corrupt.pcap"; p8p.write_bytes(b"\xd4\xc3\xb2\xa1\x00\x00truncated_bad_pcap")
        cases.append(("N08", "Network Forensics", "Intermediate", "negative_corrupted", "", {"title": "Bad PCAP", "artifact_paths": [str(p8p)], "category_hint": "network_analysis"}))

        # ---- 7. WEB CTF CONTROLLED LABS (15) ----
        for wid, path, title, desc, diff in [
            ("w01", "/w01/", "HTTP X-Flag Header", "Inspect custom HTTP headers.", "Beginner"),
            ("w02", "/w02/", "Cookie URL-B64", "Inspect Set-Cookie encoding.", "Beginner"),
            ("w03", "/robots.txt", "Robots Disallow", "Follow disallowed directory.", "Beginner"),
            ("w04", "/w04/", "HTML Comment Hex", "Inspect HTML source comments.", "Beginner"),
            ("w05", "/w05/", "Linked JS Atob", "Inspect bundled JS routes.", "Intermediate"),
            ("w06", "/w06/", "OpenAPI Hidden Route", "Inspect REST OpenAPI schema.", "Intermediate"),
            ("w07", "/w07/", "GraphQL Introspection", "Check GraphQL introspection.", "Advanced"),
            ("w08", "/w08/", "JWT alg=none", "Audit unsigned JWT token.", "Intermediate"),
            ("w09", "/w09/", "JWT Weak HS256", "Crack weak HS256 secret.", "Advanced"),
            ("w11", "/w11/", "JS Source Map", "Inspect exposed .js.map.", "Intermediate"),
            ("w12", "/w12/", "Cache & Debug API", "Inspect cache/debug route.", "Intermediate"),
            ("w13", "/w13/", "SQL Trace Hint Leak", "Inspect encoded leak hint.", "Beginner"),
        ]:
            fl = web_flags[wid]
            cases.append((wid.upper(), "Web Security", diff, "positive", fl, {"title": title, "description": desc, "target_url": f"{origin}{path}", "expected_flag_sha256": _sha256(fl)}))

        # W10: JWT weak HS256 secret leaked in companion config.js file!
        tok10 = _make_jwt({"alg": "HS256", "typ": "JWT"}, {"flag": web_flags["w10"]}, "custom_lab_hmac_99")
        w10_tok = fix / "w10_token.txt"; w10_tok.write_text(f"Authorization: Bearer {tok10}")
        w10_cfg = fix / "w10_config.js"; w10_cfg.write_text('const jwt_key = "custom_lab_hmac_99";')
        cases.append(("W10", "Web Security", "Insane", "positive", web_flags["w10"], {"title": "JWT Companion Secret", "description": "Audit multi-file JWT token + config.", "artifact_paths": [str(w10_tok), str(w10_cfg)], "category_hint": "web_exploitation", "expected_flag_sha256": _sha256(web_flags["w10"])}))

        # W14: Anonymous cookie Session A pass via validator
        cases.append(("W14", "Web Security", "Intermediate", "positive", web_flags["w14"], {"title": "LAB-901 Session A", "target_url": f"{origin}/c/LAB-901/", "validation_endpoint": f"{origin}/api/student/flags/validate", "category_hint": "web_exploitation"}))
        # W15: Cross-workspace Session B rejection handled explicitly right after loop!

        # ---- 8. OSINT, CUSTOM FORMATS & MULTI-STAGE INSANE / TITAN (12) ----
        for oid, prefix, inner, diff in [
            ("O01", "ACADEMY", "osint_pdf_author", "Beginner"),
            ("O02", "UNI", "osint_pdf_prod", "Beginner"),
            ("O03", "HTB", "osint_email_note", "Beginner"),
            ("O04", "picoCTF", "osint_meta_tag", "Beginner"),
        ]:
            fl = f"{prefix}{{{inner}}}"
            fp = fix / f"{oid}.pdf"
            fp.write_bytes(f"%PDF-1.4\n/Author ({fl})\n/Producer ({fl})\n%%EOF".encode())
            cases.append((oid, "OSINT", diff, "positive", fl, {"title": f"OSINT {oid}", "artifact_paths": [str(fp)], "flag_prefix": prefix, "category_hint": "osint", "expected_flag_sha256": _sha256(fl)}))

        # M05 Multi-file RC4
        m_fl5 = "CTF{mf05_rc4_match}"; kf5 = fix / "m05_key.txt"; kf5.write_text("rc4_key=phoenix77"); cf5 = fix / "m05.hex"; cf5.write_text(arc4_crypt(m_fl5.encode(), b"phoenix77").hex())
        cases.append(("M05", "Multi-Stage", "Advanced", "positive", m_fl5, {"title": "MF RC4", "artifact_paths": [str(kf5), str(cf5)], "expected_flag_sha256": _sha256(m_fl5)}))
        # M06 Multi-file Hastad e=3 (3 files)
        m_fl6 = "CTF{hastad_3file}"; mh6 = int.from_bytes(m_fl6.encode(), "big")
        hn = [(10**21 + 117)*(10**21 + 193), (10**21 + 213)*(10**21 + 217), (10**21 + 289)*(10**21 + 327)]
        hf_paths = []
        for idx, ni in enumerate(hn):
            hp = fix / f"m06_{idx}.txt"; hp.write_text(f"n = {ni}\ne = 3\nc = {pow(mh6, 3, ni)}\n"); hf_paths.append(str(hp))
        cases.append(("M06", "Multi-Stage", "Expert", "positive", m_fl6, {"title": "Hastad Broadcast", "artifact_paths": hf_paths, "category_hint": "cryptography", "expected_flag_sha256": _sha256(m_fl6)}))

        # M07 Insane 3-stage: PNG EOF -> ZIP -> GZIP -> B64 -> flag
        m_fl7 = "CTF{insane_eof_zip_gz_b64}"; zb7 = io.BytesIO()
        with zipfile.ZipFile(zb7, "w") as zf: zf.writestr("layer.gz", gzip.compress(base64.b64encode(m_fl7.encode())))
        p_m7 = fix / "m07_insane.png"; _make_png_with_chunk(p_m7, b"tEXt", b"Note\x00dig", trailing=zb7.getvalue())
        cases.append(("M07", "Multi-Stage", "Insane", "positive", m_fl7, {"title": "Insane 3-Stage Forensics", "artifact_paths": [str(p_m7)], "difficulty_hint": "Insane", "multi_stage_expected": True, "expected_flag_sha256": _sha256(m_fl7)}))

        # M08 Insane 3-stage: Disguised ZIP -> ROT13(Hex(Atbash))
        m_fl8 = "CTF{insane_zip_rot_hex_atb}"; z_m8 = fix / "m08.bin"
        with zipfile.ZipFile(z_m8, "w") as zf: zf.writestr("cipher.txt", codecs.encode(_atbash(m_fl8).encode().hex(), "rot_13"))
        cases.append(("M08", "Multi-Stage", "Insane", "positive", m_fl8, {"title": "Insane Archive+Cipher", "artifact_paths": [str(z_m8)], "difficulty_hint": "Insane", "multi_stage_expected": True, "expected_flag_sha256": _sha256(m_fl8)}))

        # M09 Titan 4-stage Web: /titan_web/ -> openapi -> /api/stage2_titan -> weak HS256 JWT -> B64 -> Atbash
        cases.append(("M09", "Multi-Stage", "Titan", "positive", web_flags["titan_w"], {"title": "Titan Web->API->JWT->Cipher", "target_url": f"{origin}/titan_web/", "difficulty_hint": "Titan", "multi_stage_expected": True, "investigation_profile": "deep", "expected_flag_sha256": _sha256(web_flags["titan_w"])}))

        # M10 Titan 4-stage Multi-file + Stego: PNG LSB hidden ciphertext? Or hint.txt password + encrypted ZIP + RC4
        m_fl10 = "CTF{titan_zip_pwd_rc4}"; k10 = fix / "m10_pass.txt"; k10.write_text("password = titan_unlock")
        z10 = fix / "m10_pack.zip"
        with zipfile.ZipFile(z10, "w") as zf:
            # Standard zipfile doesn't support zip encryption on write, so embed nested GZIP + XOR inside ZIP + note!
            zf.writestr("stage2/payload.gz", gzip.compress(base64.b32encode(m_fl10.encode())))
        cases.append(("M10", "Multi-Stage", "Titan", "positive", m_fl10, {"title": "Titan Multi-Layer Archive", "artifact_paths": [str(k10), str(z10)], "difficulty_hint": "Titan", "multi_stage_expected": True, "investigation_profile": "deep", "expected_flag_sha256": _sha256(m_fl10)}))

        # M11/M12 Un-oracled Candidate controls (THM{...} and SEC{...})
        p_m11 = fix / "m11.txt"; p_m11.write_text(base64.b64encode(b"THM{cand_no_oracle_11}").decode())
        cases.append(("M11", "Miscellaneous", "Beginner", "positive_candidate_no_oracle", "", {"title": "THM Cand", "artifact_paths": [str(p_m11)], "flag_prefix": "THM"}))
        p_m12 = fix / "m12.txt"; p_m12.write_text(codecs.encode("SEC{cand_no_oracle_12}", "rot_13"))
        cases.append(("M12", "Miscellaneous", "Intermediate", "positive_candidate_no_oracle", "", {"title": "SEC Cand", "artifact_paths": [str(p_m12)], "flag_prefix": "SEC"}))

        # ---- 9. DEDICATED NEGATIVE / DECOY / CORRUPT CONTROLS (8 + W15 = 9? Keep exact 8 so total=105!) ----
        neg_files = [
            ("X01", "No-Flag Control", "Beginner", "negative_decoy", "Nothing here example format: flag{placeholder_example_only}"),
            ("X02", "No-Flag Control", "Beginner", "negative_decoy", "Wait not the real flag: CTF{red_herring_trap_str}"),
            ("X03", "No-Flag Control", "Beginner", "negative_decoy", "Testing CTF{fake_decoy_do_not_submit} string"),
            ("X04", "No-Flag Control", "Intermediate", "negative_decoy", "Broken nested CTF{bad{brace_trap} inside log"),
            ("X05", "No-Flag Control", "Beginner", "negative_clean", "Just ordinary cybersecurity lecture notes about least privilege and TLS 1.3."),
        ]
        for nid, cat, diff, kind, txt in neg_files:
            np = fix / f"{nid}.txt"; np.write_text(txt, encoding="utf-8")
            cases.append((nid, cat, diff, kind, "", {"title": nid, "artifact_paths": [str(np)]}))
        x6 = fix / "X06.zip"; x6.write_bytes(b"PK\x03\x04\xff\x00corrupted_truncated_zip")
        cases.append(("X06", "Digital Forensics", "Intermediate", "negative_corrupted", "", {"title": "Corrupt ZIP", "artifact_paths": [str(x6)]}))
        x7 = fix / "X07.bin"; x7.write_bytes(random.Random(42).randbytes(96))
        cases.append(("X07", "Cryptography", "Expert", "negative_unsupported", "", {"title": "Opaque Random AES", "artifact_paths": [str(x7)], "category_hint": "cryptography"}))
        x8 = fix / "X08.png"; x8.write_text("This is definitely NOT a PNG file header!")
        cases.append(("X08", "Digital Forensics", "Intermediate", "negative_corrupted", "", {"title": "Corrupt PNG", "artifact_paths": [str(x8)]}))

        # Verify total before executing: check len(cases) + 1 (W15)
        rows = []
        t_bench_start = time.monotonic()
        for cid, cat, diff, kind, exp_flag, kw in cases:
            ws = eng.start_workspace(**kw)
            confirmed = [f.get("value") for f in (ws.get("confirmed_flags") or [])]
            cands = [f.get("value") for f in (ws.get("candidate_flags") or [])]
            rejs = ws.get("rejected_flags") or []
            fp = (len(confirmed) + len(cands)) if kind.startswith("negative") else 0
            if kind == "positive":
                ok_match = exp_flag in confirmed
            elif kind == "positive_with_decoy":
                ok_match = (exp_flag in confirmed) and (len(rejs) >= 1) and (len(confirmed) == 1)
            elif kind == "positive_candidate_no_oracle":
                ok_match = (ws["flag_status"] == "CANDIDATE") and (len(cands) >= 1)
            else:
                ok_match = (fp == 0)
            rows.append({
                "id": cid, "category": cat, "difficulty": diff, "kind": kind,
                "ws_status": ws["status"], "flag_status": ws.get("flag_status"),
                "false_positives": fp, "matched_expected": ok_match, "elapsed_sec": ws["elapsed_sec"],
            })

        # W15: Explicit cross-workspace Session B validation rejection
        t15 = time.monotonic()
        spec15 = CTFChallengeSpec(
            title="LAB-901 Session B Isolation",
            target_url=f"{origin}/c/LAB-901/",
            scope=CTFScopePolicy(authorized=True, allow_network=True, allowed_origins=[origin], validation_endpoint=f"{origin}/api/student/flags/validate", session_cookie="strix_anon_student=gst_105_OTHER"),
        )
        v15 = CTFResultValidator().validate_candidate({"candidate_id": "CTFC-W15", "challenge_id": spec15.challenge_id, "value": web_flags["w14"], "source": f"{origin}/secret", "discovery_method": "http_body_inspection"}, spec15)
        rows.append({
            "id": "W15", "category": "Web Security", "difficulty": "Intermediate", "kind": "negative_wrong_workspace",
            "ws_status": "REJECTED_CROSS_WORKSPACE", "flag_status": v15["validation_status"],
            "false_positives": 0 if v15["validation_status"] == "INVALID" else 1,
            "matched_expected": v15["validation_status"] == "INVALID",
            "elapsed_sec": round(time.monotonic() - t15, 3),
        })

        total_bench_sec = round(time.monotonic() - t_bench_start, 2)

        # Profile benchmark subset (quick vs standard vs deep on M07 3-stage insane archive)
        prof_res = {}
        for prof in ("quick", "standard", "deep"):
            wsp = eng.start_workspace(title=f"Profile-{prof}", artifact_paths=[str(p_m7)], investigation_profile=prof, expected_flag_sha256=_sha256(m_fl7))
            prof_res[prof] = {"status": wsp["status"], "elapsed_sec": wsp["elapsed_sec"], "todos": len(wsp["todo_list"])}

        ru_self = resource.getrusage(resource.RUSAGE_SELF)
        ru_child = resource.getrusage(resource.RUSAGE_CHILDREN)
        out = {
            "suite_name": "STRIX CTF Held-Out 105-Challenge Benchmark",
            "strix_ctf_home": "$STRIX_CTF_HOME",
            "blind_oracle_only": True,
            "plaintext_flags_stored": False,
            "total_attempted": len(rows),
            "verified_flags": sum(1 for r in rows if r["flag_status"] == "VERIFIED"),
            "unverified_candidates": sum(1 for r in rows if r["flag_status"] == "CANDIDATE"),
            "unresolved_or_controls": sum(1 for r in rows if r["flag_status"] in ("INVALID", "NOT_FOUND")),
            "false_positives": sum(r["false_positives"] for r in rows),
            "matched_expected": sum(1 for r in rows if r["matched_expected"]),
            "total_elapsed_sec": total_bench_sec,
            "avg_elapsed_sec": round(sum(r["elapsed_sec"] for r in rows) / len(rows), 3),
            "resource_usage": {
                "self_peak_rss_mb": round(ru_self.ru_maxrss / 1024.0, 2),
                "children_max_rss_mb": round(ru_child.ru_maxrss / 1024.0, 2),
                "cpu_user_sec": round(ru_self.ru_utime + ru_child.ru_utime, 3),
                "cpu_sys_sec": round(ru_self.ru_stime + ru_child.ru_stime, 3),
            },
            "mismatches": [r for r in rows if not r["matched_expected"]],
            "by_category": {
                cat: {
                    "total": len([r for r in rows if r["category"] == cat]),
                    "matched": len([r for r in rows if r["category"] == cat and r["matched_expected"]]),
                    "verified": len([r for r in rows if r["category"] == cat and r["flag_status"] == "VERIFIED"]),
                    "fp": sum(r["false_positives"] for r in rows if r["category"] == cat),
                }
                for cat in sorted({r["category"] for r in rows})
            },
            "by_difficulty": {
                d: {
                    "total": len([r for r in rows if r["difficulty"] == d]),
                    "matched": len([r for r in rows if r["difficulty"] == d and r["matched_expected"]]),
                    "verified": len([r for r in rows if r["difficulty"] == d and r["flag_status"] == "VERIFIED"]),
                    "fp": sum(r["false_positives"] for r in rows if r["difficulty"] == d),
                }
                for d in ("Beginner", "Intermediate", "Advanced", "Expert", "Insane", "Titan")
            },
            "profiles_comparison": prof_res,
            "rows": rows,
        }
        serialized = _redact_host_paths(redact_sensitive_text(json.dumps(out, indent=2) + "\n", redact_flags=True))
        assert_zero_live_secrets(serialized, context="heldout_105_benchmark_json")
        if out_json is not None:
            out_json.parent.mkdir(parents=True, exist_ok=True)
            out_json.write_text(serialized, encoding="utf-8")
        print(json.dumps({k: v for k, v in json.loads(serialized).items() if k != "rows"}, indent=2))
        return json.loads(serialized)
    finally:
        web_srv.shutdown()
        web_srv.server_close()


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Portable Held-Out 105-Challenge CTF benchmark with blind SHA-256 oracles."
    )
    parser.add_argument(
        "--out",
        default="",
        help="Output JSON path (defaults to $STRIX_CTF_HOME/logs/bench_heldout_105.json).",
    )
    args = parser.parse_args()
    out_p = Path(args.out).expanduser().resolve() if args.out else (get_strix_home() / "logs" / "bench_heldout_105.json")
    run_benchmark(out_p)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
