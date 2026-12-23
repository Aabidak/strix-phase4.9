#!/usr/bin/env python3
"""
Comprehensive automated verification suite for STRIX Phase 4.9 (Portable CTF Student Edition).

Tests all major CTF categories, pure-Python solvers, local HTTP Web CTF scope enforcement,
aligned writeup export, router placeholder safety, and repository portability.
"""
from __future__ import annotations

import base64
import codecs
import hashlib
import http.server
import io
import json
import os
import py_compile
import sqlite3
import struct
import sys
import threading
import wave
import zipfile
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

os.environ.setdefault("STRIX_HOME", str(ROOT))

from ctf import (
    CTFChallengeSpec,
    CTFIntelligenceNode,
    CTFScopePolicy,
    analyze_elf_security,
    cyclic_create,
    cyclic_find,
    decode_jwt_token,
    decode_whitespace_stego,
    decode_zero_width_stego,
    deobfuscate_re_script,
    detect_magic_type,
    extract_forensics_deep,
    extract_image_multichannel_lsb,
    extract_wav_lsb,
    format_playbook,
    generate_practice_pack,
    parse_pcap_pure_python,
    parse_png_chunks,
    recursive_decode_text,
    save_ctf_writeup,
    solve_weak_rsa,
    vigenere_crib_solve,
    xor_crib_solve,
)


def _sha256(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()


def test_crypto_recursive_multilayer_decode():
    flag = "CTF{layered_b64_hex_rot13_ok}"
    payload = base64.b64encode(codecs.encode(flag, "rot_13").encode().hex().encode()).decode()
    hits = recursive_decode_text(payload, max_depth=6)
    assert any(flag in h["decoded"] for h in hits), hits


def test_crypto_repeating_key_xor_crib():
    flag = "CTF{repeating_xor_key_recovery_works}"
    key = b"cyber"
    ct = bytes(b ^ key[i % len(key)] for i, b in enumerate(flag.encode()))
    hits = xor_crib_solve(ct)
    assert any(flag in h["decoded"] for h in hits), hits


def test_crypto_vigenere_crib():
    # Encrypt flag with key "key"
    plain = "CTF{vigenere_crib_broken}"
    key = "key"
    out = []
    ki = 0
    for ch in plain:
        if "a" <= ch <= "z":
            out.append(chr((ord(ch) - 97 + ord(key[ki % len(key)]) - 97) % 26 + 97))
            ki += 1
        elif "A" <= ch <= "Z":
            out.append(chr((ord(ch) - 65 + ord(key[ki % len(key)]) - 97) % 26 + 65))
            ki += 1
        else:
            out.append(ch)
    ct = "".join(out)
    hits = vigenere_crib_solve(ct)
    assert any(plain in h["decoded"] for h in hits), hits


def test_crypto_weak_rsa_attacks():
    # 1. Small e=3 cube root
    flag1 = "CTF{small_e_cube_root}"
    m1 = int.from_bytes(flag1.encode(), "big")
    c1 = pow(m1, 3)
    res1 = solve_weak_rsa(n=c1 + 10**30 + 7, e=3, c=c1)
    assert res1["solved"] and flag1 in res1["plaintext"]

    # 2. Fermat close primes
    flag2 = "CTF{fermat}"
    m2 = int.from_bytes(flag2.encode(), "big")
    p = 1000000000000000000000000000057
    q = 1000000000000000000000000000099
    n2 = p * q
    e2 = 65537
    c2 = pow(m2, e2, n2)
    res2 = solve_weak_rsa(n=n2, e=e2, c=c2)
    assert res2["solved"] and flag2 in res2["plaintext"]

    # 3. Common modulus
    flag3 = "CTF{common_mod}"
    m3 = int.from_bytes(flag3.encode(), "big")
    e_a, e_b = 17, 65537
    c_a = pow(m3, e_a, n2)
    c_b = pow(m3, e_b, n2)
    res3 = solve_weak_rsa(n=n2, e=e_a, c=c_a, e2=e_b, c2=c_b)
    assert res3["solved"] and flag3 in res3["plaintext"]


def test_stego_zero_width_and_whitespace():
    flag = "CTF{zero_width_verified}"
    bits = "".join(f"{ord(c):08b}" for c in flag)
    zw_text = "Normal note" + "".join("\u200b" if b == "0" else "\u200c" for b in bits)
    hits = decode_zero_width_stego(zw_text)
    assert any(flag in h["decoded"] for h in hits), hits

    ws_flag = "CTF{ws_stego}"
    ws_bits = "".join(f"{ord(c):08b}" for c in ws_flag)
    ws_text = "\n".join("line" + (" " if b == "0" else "\t") for b in ws_bits)
    ws_hits = decode_whitespace_stego(ws_text)
    assert any(ws_flag in h["decoded"] for h in ws_hits), ws_hits


def test_stego_png_ztxt_and_multichannel_lsb(tmp_path: Path):
    from PIL import Image

    # 1. PNG RGB LSB
    flag_lsb = "CTF{png_rgb_lsb_recovered}\x00"
    bits = [int(b) for ch in flag_lsb.encode() for b in f"{ch:08b}"]
    img = Image.new("RGB", (64, 64), (100, 120, 140))
    px = list(img.get_flattened_data() if hasattr(img, "get_flattened_data") else img.getdata())
    bi = 0
    new_px = []
    for r, g, b in px:
        if bi < len(bits):
            r = (r & ~1) | bits[bi]; bi += 1
        if bi < len(bits):
            g = (g & ~1) | bits[bi]; bi += 1
        if bi < len(bits):
            b = (b & ~1) | bits[bi]; bi += 1
        new_px.append((r, g, b))
    img.putdata(new_px)
    png_path = tmp_path / "lsb.png"
    img.save(png_path)
    lsb_hits = extract_image_multichannel_lsb(png_path)
    assert any("CTF{png_rgb_lsb_recovered}" in h["decoded"] for h in lsb_hits), lsb_hits

    # 2. PNG zTXt chunk parser
    raw = png_path.read_bytes()
    zdata = b"Secret\x00\x00" + zlib.compress(b"CTF{png_ztxt_chunk_ok}")
    zchunk = struct.pack(">I", len(zdata)) + b"zTXt" + zdata + struct.pack(">I", zlib.crc32(b"zTXt" + zdata) & 0xFFFFFFFF)
    iend_pos = raw.rfind(b"IEND") - 4
    patched = raw[:iend_pos] + zchunk + raw[iend_pos:]
    chunks = parse_png_chunks(patched)
    assert any("CTF{png_ztxt_chunk_ok}" in str(c.get("text", "")) for c in chunks), chunks


def test_stego_wav_lsb(tmp_path: Path):
    wav_path = tmp_path / "tone.wav"
    msg = b"CTF{wav_audio_lsb_ok}\x00"
    bits = [int(b) for byte in msg for b in f"{byte:08b}"]
    samples = bytearray([128] * (len(bits) + 64))
    for i, bit in enumerate(bits):
        samples[i] = (samples[i] & ~1) | bit
    with wave.open(str(wav_path), "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(1)
        wf.setframerate(8000)
        wf.writeframes(bytes(samples))
    hits = extract_wav_lsb(wav_path)
    assert any("CTF{wav_audio_lsb_ok}" in h["decoded"] for h in hits), hits


def test_forensics_zip_sqlite_and_magic_mismatch(tmp_path: Path):
    # Disguised ZIP saved with .jpg extension
    zpath = tmp_path / "not_really_a_photo.jpg"
    with zipfile.ZipFile(zpath, "w") as zf:
        zf.writestr("secret.txt", "CTF{disguised_zip_forensics}")
    magic = detect_magic_type(zpath.read_bytes(), ".jpg")
    assert magic["detected_type"] == "zip" and magic["extension_mismatch"] is True
    fres = extract_forensics_deep(zpath)
    assert any("CTF{disguised_zip_forensics}" in blob for _, blob in fres["blobs"])

    # SQLite DB forensic dump
    dbp = tmp_path / "evidence.db"
    conn = sqlite3.connect(str(dbp))
    conn.execute("CREATE TABLE notes (id INT, body TEXT)")
    conn.execute("INSERT INTO notes VALUES (1, 'CTF{sqlite_forensics_dump}')")
    conn.commit()
    conn.close()
    dres = extract_forensics_deep(dbp)
    assert any("CTF{sqlite_forensics_dump}" in blob for _, blob in dres["blobs"])


def test_web_ctf_local_http_and_jwt():
    # JWT decode check
    hdr = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).decode().rstrip("=")
    pay = base64.urlsafe_b64encode(json.dumps({"user": "student", "flag": "CTF{jwt_decoded_clean}"}).encode()).decode().rstrip("=")
    token = f"{hdr}.{pay}."
    decoded = decode_jwt_token(token)
    assert decoded is not None and decoded["payload"]["flag"] == "CTF{jwt_decoded_clean}"

    # Spin up local authorized HTTP server for end-to-end Web CTF solve
    expected = "CTF{local_web_header_and_comment_ok}"

    class _Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == "/robots.txt":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"User-agent: *\nDisallow: /secret\n")
            elif self.path == "/secret":
                self.send_response(200)
                self.end_headers()
                self.wfile.write(f"<!-- {expected} -->".encode())
            else:
                self.send_response(200)
                self.send_header("X-Hint", "check robots.txt")
                self.end_headers()
                self.wfile.write(b"<html><body>Welcome Student!</body></html>")

        def log_message(self, format, *args):
            return

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        origin = f"http://127.0.0.1:{port}"
        spec = CTFChallengeSpec(
            title="Local Web CTF Test",
            description="Inspect web headers, robots.txt, and HTML comments.",
            project_id="CTF-PYTEST",
            target_url=origin + "/",
            category_hint="web_exploitation",
            expected_flag_sha256=_sha256(expected),
            scope=CTFScopePolicy(authorized=True, allow_network=True, allowed_origins=[origin]),
        )
        res = CTFIntelligenceNode().solve_challenge(spec)
        assert str(res["status"]).lower() == "solved_validated"
        assert any(f["value"] == expected for f in res["valid_flags"])
    finally:
        srv.shutdown()
        srv.server_close()


def test_pwn_cyclic_and_elf_triage():
    pat = cyclic_create(200)
    assert len(pat) == 200
    found = cyclic_find(pat[44:48])
    assert found["found"] is True and found["offset"] == 44
    # Hex little-endian lookup
    le_val = hex(int.from_bytes(pat[16:20], "little"))
    found_hex = cyclic_find(le_val)
    assert found_hex["found"] is True and found_hex["offset"] == 16
    # Safe static ELF triage on system /bin/ls (zero execution)
    ls_bin = Path("/bin/ls")
    if ls_bin.is_file():
        elf_info = analyze_elf_security(ls_bin)
        assert elf_info["is_elf"] is True and "mitigations" in elf_info


def test_re_pyc_and_js_deobfuscate(tmp_path: Path):
    src = tmp_path / "chal.py"
    src.write_text('def check(): return "CTF{pyc_static_disasm_ok}"\n', encoding="utf-8")
    pyc = tmp_path / "chal.pyc"
    py_compile.compile(str(src), cfile=str(pyc), doraise=True)
    re_res = deobfuscate_re_script(pyc)
    assert any("CTF{pyc_static_disasm_ok}" in blob for _, blob in re_res["blobs"])


def test_practice_pack_end_to_end_and_writeup_export(tmp_path: Path):
    manifest = generate_practice_pack(tmp_path / "pack")
    assert manifest["challenge_count"] == 6
    node = CTFIntelligenceNode()
    for ch in manifest["challenges"]:
        spec = CTFChallengeSpec(
            title=ch["title"],
            description=ch["hint"],
            project_id="CTF-PYTEST-PACK",
            artifact_paths=[ch["artifact"]],
            category_hint=ch["category"],
            expected_flag_sha256=ch["expected_flag_sha256"],
        )
        res = node.solve_challenge(spec)
        assert str(res["status"]).lower() == "solved_validated", f"Failed {ch['id']}: {res}"
        saved = save_ctf_writeup(res, tmp_path / "writeups", stem=ch["id"])
        assert Path(saved["markdown"]).is_file()
        assert Path(saved["html"]).is_file()
        assert Path(saved["json"]).is_file()
        md = Path(saved["markdown"]).read_text(encoding="utf-8")
        assert res["valid_flags"][0]["value"] in md


def test_playbook_and_router_placeholder_safety(monkeypatch):
    pb = format_playbook("crypto")
    assert "Cryptography CTF Playbook" in pb

    import strix_router as router
    monkeypatch.setenv("GROQ_API_KEY", "YOUR_GROQ_API_KEY_HERE")
    assert router.load_key("GROQ_API_KEY", cli_cfg_path="/nonexistent", launcher_path="/nonexistent", rc_paths=()) == ""


def test_portability_no_hardcoded_host_paths():
    bad = []
    needle = "/home/" + "kali"
    runtime_generated = {
        "config/mcp-config.json",
        "config/api_keys.env",
        "config/cli-config.json",
        "config/providers.json",
        "config/settings.json",
        "mcp-servers.json",
        "skill-registry/tool_health.json",
        "skill-registry/toolchain_verified.json",
    }
    for dp, _, fns in os.walk(ROOT):
        if any(part in dp for part in (".venv", ".git", "__pycache__", "ctf_projects", "logs", "assurance", "run", "strix_runs")):
            continue
        for fn in fns:
            if fn.endswith((".db", ".pyc", ".png", ".jpg")):
                continue
            p = Path(dp) / fn
            rel = str(p.relative_to(ROOT))
            if rel in runtime_generated:
                continue
            if needle in p.read_text(encoding="utf-8", errors="ignore"):
                bad.append(rel)
    assert bad == [], f"Found hardcoded host path in: {bad}"
