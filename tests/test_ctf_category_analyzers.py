#!/usr/bin/env python3
"""Synthetic unit and mock HTTP tests for `intelligence.category_analyzers` and CTF node integration."""
from __future__ import annotations

import base64
from http.server import BaseHTTPRequestHandler, HTTPServer
import http.cookiejar
import io
import json
import math
import os
import sqlite3
import struct
import sys
import tempfile
import threading
import urllib.request
import wave
import zipfile
import zlib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ctf import ctf_solvers_pro  # noqa: E402
from ctf.analyzer import CTFChallengeAnalyzer, MAX_INSPECTION_CACHE  # noqa: E402
from ctf.memory_store import CTFMemoryStore  # noqa: E402
from ctf.models import CTFBudget, CTFChallengeSpec, CTFScopePolicy  # noqa: E402
from ctf.node import CTFIntelligenceNode  # noqa: E402
from ctf.tool_selector import CTFToolSelector  # noqa: E402
from ctf.web_ctf_investigator import (  # noqa: E402
    _compute_origin_and_prefix,
    _is_gateway_prefix,
    _resolve_candidate_urls,
    investigate_web_ctf,
)
from intelligence.category_analyzers import (  # noqa: E402
    _cyclic_pattern,
    _HAS_CAPSTONE,
    _HAS_CRYPTOGRAPHY,
    _HAS_PIL,
    analyze_aes_with_companion_keys,
    analyze_crash_dump_and_cyclic,
    analyze_elf_capstone_xor,
    analyze_forensics_or_stego_artifact,
    analyze_pcap_deep,
    analyze_rsa_suite,
    analyze_wav_lsb_and_morse,
    audit_cloud_container_config,
    carve_sqlite_and_wal,
    convert_exif_gps_and_correlate,
    decode_baconian,
    decode_base58,
    decrypt_affine,
    inspect_pdf_deep,
    inspect_png_ihdr_and_lsb,
    interpret_brainfuck_ook,
    parse_java_class,
    parse_wasm_module,
    recover_lcg_params,
    rsa_wiener,
    scan_git_repository,
)


def _pad_pkcs7(data: bytes, block: int = 16) -> bytes:
    rem = block - (len(data) % block)
    return data + bytes([rem]) * rem


def _build_minimal_elf64_x86(text_bytes: bytes, rodata_bytes: bytes) -> bytes:
    """Build a minimal synthetic 64-bit little-endian x86-64 ELF with .text, .rodata, and .shstrtab."""
    shstrtab = b"\x00.text\x00.rodata\x00.shstrtab\x00"
    off_text = 64
    off_rodata = off_text + len(text_bytes)
    off_shstr = off_rodata + len(rodata_bytes)
    # Align section header table to 8 bytes
    pad_len = (8 - (off_shstr + len(shstrtab)) % 8) % 8
    off_shdr = off_shstr + len(shstrtab) + pad_len

    ehdr = struct.pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01" + b"\x00" * 9,
        2,  # ET_EXEC
        62,  # EM_X86_64
        1,  # EV_CURRENT
        0x401000,  # e_entry
        0,  # e_phoff
        off_shdr,  # e_shoff
        0,  # e_flags
        64,  # e_ehsize
        0,  # e_phentsize
        0,  # e_phnum
        64,  # e_shentsize
        4,  # e_shnum
        3,  # e_shstrndx
    )
    sh_null = struct.pack("<IIQQQQIIQQ", 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    sh_text = struct.pack("<IIQQQQIIQQ", 1, 1, 6, 0x401000, off_text, len(text_bytes), 0, 0, 16, 0)
    sh_rodata = struct.pack("<IIQQQQIIQQ", 7, 1, 2, 0x402000, off_rodata, len(rodata_bytes), 0, 0, 16, 0)
    sh_shstr = struct.pack("<IIQQQQIIQQ", 15, 3, 0, 0, off_shstr, len(shstrtab), 0, 0, 1, 0)
    return ehdr + text_bytes + rodata_bytes + shstrtab + (b"\x00" * pad_len) + sh_null + sh_text + sh_rodata + sh_shstr


def _build_minimal_png(width: int, height: int, ihdr_height_override: int | None = None, rgb_pixels: bytes | None = None) -> bytes:
    """Build a minimal valid RGB PNG; optionally corrupt IHDR height while preserving original CRC."""
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    orig_ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    orig_crc = zlib.crc32(b"IHDR" + orig_ihdr_data) & 0xFFFFFFFF
    shown_h = ihdr_height_override if ihdr_height_override is not None else height
    ihdr_data = struct.pack(">IIBBBBB", width, shown_h, 8, 2, 0, 0, 0)
    ihdr_chunk = struct.pack(">I", 13) + b"IHDR" + ihdr_data + struct.pack(">I", orig_crc)

    if rgb_pixels is None:
        rgb_pixels = b"\x00\x00\x00" * (width * height)
    raw_scanlines = b"".join(b"\x00" + rgb_pixels[y * width * 3 : (y + 1) * width * 3] for y in range(height))
    idat = _chunk(b"IDAT", zlib.compress(raw_scanlines))
    iend = _chunk(b"IEND", b"")
    return b"\x89PNG\r\n\x1a\n" + ihdr_chunk + idat + iend


def _ip_checksum(hdr: bytes) -> int:
    if len(hdr) % 2:
        hdr += b"\x00"
    total = sum(struct.unpack(f"!{len(hdr) // 2}H", hdr))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def _eth_ipv4_frame(src_ip: str, dst_ip: str, proto: int, l4_payload: bytes) -> bytes:
    eth = b"\xaa\xbb\xcc\xdd\xee\xff\x11\x22\x33\x44\x55\x66\x08\x00"
    src_b = bytes(int(x) for x in src_ip.split("."))
    dst_b = bytes(int(x) for x in dst_ip.split("."))
    total_len = 20 + len(l4_payload)
    ip_hdr = struct.pack("!BBHHHBBH4s4s", 0x45, 0, total_len, 1, 0, 64, proto, 0, src_b, dst_b)
    chk = _ip_checksum(ip_hdr)
    ip_hdr = ip_hdr[:10] + struct.pack("!H", chk) + ip_hdr[12:]
    return eth + ip_hdr + l4_payload


def _tcp_segment(sport: int, dport: int, seq: int, payload: bytes) -> bytes:
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 0x50, 0x18, 8192, 0, 0) + payload


def _udp_dns_query(sport: int, qname: str) -> bytes:
    labels = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.strip(".").split(".")) + b"\x00"
    dns = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + labels + struct.pack("!HH", 1, 1)
    return struct.pack("!HHHH", sport, 53, 8 + len(dns), 0) + dns


def _build_pcapng(frames: list[bytes]) -> bytes:
    def _block(btype: int, body: bytes) -> bytes:
        pad = (4 - len(body) % 4) % 4
        padded = body + (b"\x00" * pad)
        total = 12 + len(padded)
        return struct.pack("<II", btype, total) + padded + struct.pack("<I", total)

    shb = _block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = _block(1, struct.pack("<HHI", 1, 0, 65535))
    epbs = []
    for f in frames:
        epbs.append(_block(6, struct.pack("<IIIII", 0, 0, 0, len(f), len(f)) + f))
    return shb + idb + b"".join(epbs)


# ==============================================================================
# 1. CRYPTOGRAPHY TESTS
# ==============================================================================

def test_aes_cbc_and_gcm_companion_keys() -> None:
    if not _HAS_CRYPTOGRAPHY:
        pytest.skip("cryptography not installed")
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key = b"0123456789abcdef"
    iv = b"abcdef0123456789"
    pt_cbc = b"CTF{aes_cbc_companion_ok_101}"
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct_cbc = enc.update(_pad_pkcs7(pt_cbc)) + enc.finalize()
    ctx_cbc = [f"key = {key.hex()}", f"iv = {iv.hex()}"]
    res_cbc = analyze_aes_with_companion_keys([("blob.bin", ct_cbc)], ctx_cbc)
    assert res_cbc["ok"] is True
    assert any(pt_cbc.decode() in b[2] for b in res_cbc["blobs"])

    nonce = b"12byte_nonce"
    pt_gcm = b"CTF{aes_gcm_companion_ok_202}"
    ct_gcm = AESGCM(key).encrypt(nonce, pt_gcm, None)
    ctx_gcm = [f"key: {key.hex()}", f"nonce: {nonce.hex()}"]
    res_gcm = analyze_aes_with_companion_keys([("gcm.bin", ct_gcm)], ctx_gcm)
    assert res_gcm["ok"] is True
    assert any(pt_gcm.decode() in b[2] for b in res_gcm["blobs"])


def test_lcg_parameter_recovery() -> None:
    m = 2147483647
    a = 1103515245
    c = 12345
    state = 424242
    outputs = []
    for _ in range(7):
        state = (a * state + c) % m
        outputs.append(state)

    r_known = recover_lcg_params(outputs[:5], m=m)
    assert r_known["ok"] is True
    obs = r_known["observations"][0]
    assert obs["m"] == m
    assert obs["a"] == a
    assert obs["c"] == c
    assert obs["next_output"] == outputs[5]

    r_unknown = recover_lcg_params(outputs[:6], m=None)
    assert r_unknown["ok"] is True
    assert r_unknown["observations"][0]["next_output"] == outputs[6]


def test_rsa_wiener_continued_fraction() -> None:
    # Construct small-d Wiener-vulnerable RSA modulus using safe fixed primes
    p = 1000000007
    q = 1000000009
    n = p * q
    phi = (p - 1) * (q - 1)
    d = 17  # Very small relative to n^(1/4)
    while math.gcd(d, phi) != 1:
        d += 2
    e = pow(d, -1, phi)
    assert rsa_wiener(e, n) == d

    msg = b"wiener!"
    c = pow(int.from_bytes(msg, "big"), e, n)
    res = analyze_rsa_suite(n=n, e=e, c=c)
    assert res["ok"] is True
    assert any(msg.decode() in b[2] for b in res["blobs"])


def test_base58_baconian_and_affine_ciphers() -> None:
    # Base58 (Bitcoin alphabet)
    alphabet = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
    raw = b"CTF{base58_synth_ok}"
    val = int.from_bytes(raw, "big")
    enc_chars = []
    while val > 0:
        val, rem = divmod(val, 58)
        enc_chars.append(alphabet[rem])
    b58_str = "".join(reversed(enc_chars))
    assert decode_base58(b58_str) == raw

    # Baconian (5-bit A/B groups encoding "HELLO")
    bacon_msg = "HELLO"
    bacon_enc = " ".join("".join("B" if ((ord(ch) - 65) >> b) & 1 else "A" for b in range(4, -1, -1)) for ch in bacon_msg)
    bacon_out = decode_baconian(bacon_enc)
    assert any("HELLO" in s for s in bacon_out)

    # Affine cipher (E(x) = (5*x + 8) mod 26)
    plain = "CTF{affinesynthtest}"
    ct = "".join(chr((5 * (ord(ch) - 97) + 8) % 26 + 97) if "a" <= ch <= "z" else (chr((5 * (ord(ch) - 65) + 8) % 26 + 65) if "A" <= ch <= "Z" else ch) for ch in plain)
    aff_hits = decrypt_affine(ct)
    assert any(a == 5 and b == 8 and pt == plain for a, b, pt in aff_hits)


# ==============================================================================
# 2. REVERSE ENGINEERING & BINARY / PWN TESTS
# ==============================================================================

def test_wasm_data_segment_parser() -> None:
    plain_flag = b"CTF{wasm_plain_data_01}"
    xored_flag = bytes(b ^ 0x37 for b in b"CTF{wasm_xor_data_02}")
    payload = b"\x01\x00\x41\x00\x0b" + bytes([len(plain_flag) + 1 + len(xored_flag)]) + plain_flag + b"\x00" + xored_flag
    wasm = b"\x00asm\x01\x00\x00\x00" + b"\x0b" + bytes([len(payload)]) + payload
    res = parse_wasm_module(wasm, "sample.wasm")
    assert res["ok"] is True
    all_txt = "\n".join(b[2] for b in res["blobs"])
    assert "CTF{wasm_plain_data_01}" in all_txt
    assert "CTF{wasm_xor_data_02}" in all_txt


def test_java_class_constant_pool_parser() -> None:
    flag_s = b"CTF{java_cp_const_99}"
    # CP count = 2 (entry 1 is Utf8 tag=1)
    cp_entry = b"\x01" + struct.pack(">H", len(flag_s)) + flag_s
    class_bytes = b"\xca\xfe\xba\xbe" + struct.pack(">HHH", 0, 55, 2) + cp_entry
    res = parse_java_class(class_bytes, "Vault.class")
    assert res["ok"] is True
    assert any("CTF{java_cp_const_99}" in b[2] for b in res["blobs"])


def test_capstone_elf_static_xor_recovery() -> None:
    if not _HAS_CAPSTONE:
        pytest.skip("capstone not installed")
    key = 0x2A
    secret = b"CTF{capstone_static_xor_77}"
    rodata = b"\x00" + bytes(b ^ key for b in secret) + b"\x00"
    # x86-64: `xor al, 0x2a; ret`
    text = b"\x34\x2a\xc3"
    elf = _build_minimal_elf64_x86(text, rodata)
    res = analyze_elf_capstone_xor(elf, "checker.elf")
    assert res["ok"] is True
    assert any("CTF{capstone_static_xor_77}" in b[2] for b in res["blobs"])


def test_cyclic_offset_and_crash_dump_parser() -> None:
    pat = _cyclic_pattern(1024, 4)
    target_offset = 128
    chunk_le = struct.unpack("<I", pat[target_offset : target_offset + 4])[0]
    dump = f"SIGSEGV fault at RIP=0x{chunk_le:08x}\nRSP=0x7fffffffe000"
    res = analyze_crash_dump_and_cyclic(dump)
    assert res["ok"] is True
    offsets = res["observations"][0]["cyclic_offsets"]
    assert any(o.get("offset") == target_offset for o in offsets)


# ==============================================================================
# 3. FORENSICS & STEGANOGRAPHY TESTS
# ==============================================================================

def test_sqlite_wal_deleted_record_carver() -> None:
    with tempfile.TemporaryDirectory() as td:
        db_p = Path(td) / "evidence.db"
        conn = sqlite3.connect(str(db_p))
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA wal_autocheckpoint=0;")
        conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT);")
        conn.execute("INSERT INTO notes (body) VALUES ('CTF{sqlite_wal_carved_33}');")
        conn.commit()
        conn.execute("DELETE FROM notes;")
        conn.commit()
        # Leave connection uncheckpointed so the deleted row remains in evidence.db-wal
        res = carve_sqlite_and_wal(db_p)
        conn.close()
        assert res["ok"] is True
        joined = "\n".join(b[2] for b in res["blobs"])
        assert "CTF{sqlite_wal_carved_33}" in joined


def test_git_loose_object_scanner() -> None:
    with tempfile.TemporaryDirectory() as td:
        repo = Path(td)
        git_dir = repo / ".git"
        obj_dir = git_dir / "objects" / "ab"
        refs_dir = git_dir / "refs" / "heads"
        obj_dir.mkdir(parents=True)
        refs_dir.mkdir(parents=True)
        payload = b"CTF{git_loose_zlib_44}\n"
        git_obj = f"blob {len(payload)}\x00".encode("ascii") + payload
        (obj_dir / "cdef0123456789").write_bytes(zlib.compress(git_obj))
        (refs_dir / "main").write_text("0123456789abcdef0123456789abcdef01234567\n", encoding="utf-8")

        res = scan_git_repository(repo)
        assert res["ok"] is True
        assert any("CTF{git_loose_zlib_44}" in b[2] for b in res["blobs"])


def test_pdf_flatedecode_stream_extractor() -> None:
    comp = zlib.compress(b"BT /F1 12 Tf (CTF{pdf_flate_stream_55}) Tj ET")
    pdf = (
        b"%PDF-1.4\n"
        b"1 0 obj\n<< /Length " + str(len(comp)).encode() + b" /Filter /FlateDecode >>\n"
        b"stream\n" + comp + b"\nendstream\nendobj\n%%EOF\n"
    )
    res = inspect_pdf_deep(pdf, "secret.pdf")
    assert res["ok"] is True
    assert any("CTF{pdf_flate_stream_55}" in b[2] for b in res["blobs"])


def test_png_ihdr_height_mismatch_check() -> None:
    # Real height=24, advertised corrupted IHDR height=12, CRC kept from height=24
    png = _build_minimal_png(16, 24, ihdr_height_override=12)
    res = inspect_png_ihdr_and_lsb(png, "cropped.png")
    assert res["ok"] is True
    assert res["observations"][0].get("height_mismatch_detected") is True
    assert res["observations"][0].get("recovered_height") == 24
    assert any("crc_match=24" in b[2] for b in res["blobs"])


def test_wav_morse_and_lsb_decoder() -> None:
    sr = 8000
    freq = 800.0
    unit_sec = 0.06  # 60ms = 4 windows of 15ms
    unit_samples = int(sr * unit_sec)

    # Encode "SOS" (... --- ...)
    pattern = [
        (True, 1), (False, 1), (True, 1), (False, 1), (True, 1),  # S
        (False, 3),
        (True, 3), (False, 1), (True, 3), (False, 1), (True, 3),  # O
        (False, 3),
        (True, 1), (False, 1), (True, 1), (False, 1), (True, 1),  # S
        (False, 3),
    ]
    pcm = bytearray()
    msg_lsb = b"CTF{wav_lsb_66}\x00"
    lsb_bits = [(msg_lsb[i // 8] >> (7 - (i % 8))) & 1 for i in range(len(msg_lsb) * 8)]
    sample_idx = 0
    for is_on, units in pattern:
        for _ in range(unit_samples * units):
            amp = int(20000 * math.sin(2.0 * math.pi * freq * sample_idx / sr)) if is_on else 0
            if sample_idx < len(lsb_bits):
                # Little-endian LSB is bit 0 of the low byte (same as amp & 1)
                amp = (amp & ~1) | lsb_bits[sample_idx]
                amp = max(-32768, min(32767, amp))
            pcm.extend(struct.pack("<h", amp))
            sample_idx += 1

    buf = io.BytesIO()
    with wave.open(buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(sr)
        wf.writeframes(bytes(pcm))

    res = analyze_wav_lsb_and_morse(buf.getvalue(), "signal.wav")
    assert res["ok"] is True
    blobs_text = "\n".join(b[2] for b in res["blobs"])
    assert "CTF{wav_lsb_66}" in blobs_text
    assert any(obs.get("decoded") == "SOS" for obs in res["observations"] if "decoded" in obs)


# ==============================================================================
# 4. PCAPNG, OSINT EXIF GPS, CLOUD/CONTAINER & ESOLANG TESTS
# ==============================================================================

def test_pcapng_tcp_reassembly_and_dns_base32_exfil() -> None:
    http_part1 = b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\nCTF{pcapng_"
    http_part2 = b"tcp_stream_77}"
    f_tcp1 = _eth_ipv4_frame("10.0.0.1", "10.0.0.2", 6, _tcp_segment(80, 50000, 100, http_part1))
    f_tcp2 = _eth_ipv4_frame("10.0.0.1", "10.0.0.2", 6, _tcp_segment(80, 50000, 100 + len(http_part1), http_part2))

    secret_dns = b"CTF{dns_b32_exfil_88}"
    b32_labels = base64.b32encode(secret_dns).decode("ascii").rstrip("=").lower()
    chunk1, chunk2 = b32_labels[:18], b32_labels[18:]
    f_dns1 = _eth_ipv4_frame("10.0.0.5", "8.8.8.8", 17, _udp_dns_query(40001, f"{chunk1}.exfil.test"))
    f_dns2 = _eth_ipv4_frame("10.0.0.5", "8.8.8.8", 17, _udp_dns_query(40002, f"{chunk2}.exfil.test"))

    pcapng_bytes = _build_pcapng([f_tcp2, f_tcp1, f_dns1, f_dns2])  # Out-of-order TCP segments
    res = analyze_pcap_deep(pcapng_bytes, "capture.pcapng")
    assert res["ok"] is True
    assert res["observations"][0]["format"] == "pcapng"
    joined = "\n".join(b[2] for b in res["blobs"])
    assert "CTF{pcapng_tcp_stream_77}" in joined
    assert "CTF{dns_b32_exfil_88}" in joined


def test_exif_gps_rational_to_decimal_and_correlation() -> None:
    items: list[tuple[str, bytes]] = []
    if _HAS_PIL:
        from fractions import Fraction
        from PIL import Image

        im = Image.new("RGB", (4, 4), color=(10, 20, 30))
        exif = im.getexif()
        exif[0x8825] = {
            1: "S",
            2: (Fraction(33, 1), Fraction(52, 1), Fraction(8, 1)),  # -33.868889
            3: "E",
            4: (Fraction(151, 1), Fraction(12, 1), Fraction(36, 1)),  # 151.21
        }
        buf = io.BytesIO()
        im.save(buf, format="JPEG", exif=exif)
        items.append(("photo.jpg", buf.getvalue()))
    items.append(("note1.txt", b"author: alice_ctf\nemail: alice@example.org\n37 deg 46' 30\" N, 122 deg 25' 10\" W"))
    items.append(("note2.txt", b"contact: alice@example.org"))

    res = convert_exif_gps_and_correlate(items)
    assert res["ok"] is True
    obs = res["observations"][0]
    coords = obs["gps_coordinates"]
    assert any(abs(c["lat"] - 37.775) < 0.01 and abs(c["lon"] - (-122.419444)) < 0.01 for c in coords)
    if _HAS_PIL:
        assert any(abs(c["lat"] - (-33.868889)) < 0.01 and abs(c["lon"] - 151.21) < 0.01 for c in coords)
    assert "email:alice@example.org" in obs["shared_entities"]


def test_cloud_container_config_auditor() -> None:
    k8s_yaml = (
        "apiVersion: v1\n"
        "kind: Pod\n"
        "spec:\n"
        "  hostNetwork: true\n"
        "  containers:\n"
        "    - name: app\n"
        "      image: nginx:latest\n"
        "      securityContext:\n"
        "        privileged: true\n"
        "        runAsUser: 0\n"
    )
    rk = audit_cloud_container_config(k8s_yaml, "pod.yaml")
    k_rules = {f["rule"] for f in rk["observations"]}
    assert {"K8S_HOST_NETWORK", "K8S_PRIVILEGED_CONTAINER", "K8S_RUN_AS_ROOT", "K8S_LATEST_IMAGE"} <= k_rules

    dockerfile = "FROM python:latest\nUSER root\nADD https://example.com/app.tar.gz /app/\nENV API_KEY=REDACTED_TEST\n"
    rd = audit_cloud_container_config(dockerfile, "Dockerfile")
    d_rules = {f["rule"] for f in rd["observations"]}
    assert {"DOCKER_USER_ROOT", "DOCKER_LATEST_TAG", "DOCKER_REMOTE_ADD", "DOCKER_SECRET_ENV"} <= d_rules

    iam_json = json.dumps({"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}]})
    ri = audit_cloud_container_config(iam_json, "policy.json")
    i_rules = {f["rule"] for f in ri["observations"]}
    assert {"IAM_WILDCARD_ADMIN", "IAM_PUBLIC_PRINCIPAL"} <= i_rules


def test_bounded_brainfuck_and_ook_interpreter() -> None:
    # Generates "Hi" (72='H', 105='i')
    bf_hi = "+" * 72 + "." + "+" * 33 + "."
    res = interpret_brainfuck_ook(bf_hi)
    assert res["ok"] is True
    assert res["blobs"][0][2] == "Hi"

    # Infinite loop must terminate cleanly within max_steps
    res_loop = interpret_brainfuck_ook("+[]", max_steps=500)
    assert res_loop["ok"] is True
    assert res_loop["observations"][0]["truncated"] is True
    assert res_loop["observations"][0]["steps"] == 500


# ==============================================================================
# 5. ANALYZER INDICATORS & RE-EXPORTS TESTS
# ==============================================================================

def test_analyzer_new_indicators_and_cache_constant() -> None:
    assert MAX_INSPECTION_CACHE == 128
    assert hasattr(ctf_solvers_pro, "parse_wasm_module")
    assert hasattr(ctf_solvers_pro, "audit_cloud_container_config")
    assert hasattr(ctf_solvers_pro, "analyze_pcap_deep")

    analyzer = CTFChallengeAnalyzer()
    analyzer._INSPECTION_CACHE.clear()
    with tempfile.TemporaryDirectory() as td:
        root = Path(td)
        (root / "a.wasm").write_bytes(b"\x00asm\x01\x00\x00\x00")
        (root / "B.class").write_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x37\x00\x01")
        apk_p = root / "app.apk"
        with zipfile.ZipFile(apk_p, "w") as zf:
            zf.writestr("classes.dex", b"dex\n035\x00")
        (root / "db.wal").write_bytes(b"\x37\x7f\x06\x82" + b"\x00" * 32)
        git_head = root / ".git" / "HEAD"
        git_head.parent.mkdir(parents=True)
        git_head.write_text("ref: refs/heads/main\n", encoding="utf-8")
        (root / "Dockerfile").write_text("FROM python:3.11\nRUN echo ok\n", encoding="utf-8")
        (root / "prog.bf").write_text("+++++ +++++ [->+++++<]>+.\n", encoding="utf-8")

        store = CTFMemoryStore("IND-TEST", base_root=root)
        tools = CTFToolSelector()
        spec = CTFChallengeSpec(
            challenge_id="IND-01",
            project_id="IND-TEST",
            title="Indicator Coverage",
            artifact_paths=[
                str(root / "a.wasm"),
                str(root / "B.class"),
                str(apk_p),
                str(root / "db.wal"),
                str(git_head),
                str(root / "Dockerfile"),
                str(root / "prog.bf"),
            ],
        )
        insp = analyzer.inspect_artifacts(spec, store, tools)
        inds = set(insp["indicators"])
        for expected in ("wasm", "java_class", "apk", "sqlite_wal", "git_artifact", "cloud_config", "dockerfile", "esolang_bf_ook"):
            assert expected in inds, f"Missing indicator {expected} in {inds}"


# ==============================================================================
# 6. RFC 3986 PATH RESOLUTION, 404 FALLBACK & STAGE-2 BUDGET RESERVATION TESTS
# ==============================================================================

def test_rfc3986_and_gateway_candidate_url_ordering() -> None:
    assert _is_gateway_prefix("/c/LAB-901") is True
    assert _is_gateway_prefix("/w06") is False
    assert _is_gateway_prefix("/titan_web") is False

    orig_w, pfx_w = _compute_origin_and_prefix("http://127.0.0.1:8080/w06/")
    assert (orig_w, pfx_w) == ("http://127.0.0.1:8080", "/w06")
    assert _resolve_candidate_urls("/openapi.json", "http://127.0.0.1:8080/w06/", orig_w, pfx_w) == [
        "http://127.0.0.1:8080/openapi.json",
        "http://127.0.0.1:8080/w06/openapi.json",
    ]

    orig_g, pfx_g = _compute_origin_and_prefix("http://127.0.0.1:8080/c/LAB-901/")
    assert (orig_g, pfx_g) == ("http://127.0.0.1:8080", "/c/LAB-901")
    assert _resolve_candidate_urls("/robots.txt", "http://127.0.0.1:8080/c/LAB-901/", orig_g, pfx_g) == [
        "http://127.0.0.1:8080/c/LAB-901/robots.txt",
        "http://127.0.0.1:8080/robots.txt",
    ]

    for bad in ("/_instance/mode", "/_instance/reset", "/_instance/status", "/target-static/app.js", "/static/portal/a.js", "/labs/LAB-901", "http://127.0.0.1:8080/labs/LAB-901"):
        assert _resolve_candidate_urls(bad, "http://127.0.0.1:8080/c/LAB-901/", orig_g, pfx_g) == []


def test_mock_http_non_gateway_rfc3986_and_gateway_404_fallback() -> None:
    seen_paths: list[str] = []

    class PathHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            seen_paths.append(self.path)
            if self.path == "/w06/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>Non-gateway app</body></html>")
                return
            if self.path == "/openapi.json":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(json.dumps({"openapi": "3.0.0", "paths": {}}).encode())
                return
            if self.path == "/c/LAB-901/":
                self.send_response(200)
                self.send_header("Content-Type", "text/html")
                self.end_headers()
                self.wfile.write(b"<html><body>Gateway lab</body></html>")
                return
            if self.path == "/c/LAB-901/robots.txt":
                self.send_response(404)
                self.end_headers()
                return
            if self.path == "/robots.txt":
                self.send_response(200)
                self.send_header("Content-Type", "text/plain")
                self.end_headers()
                self.wfile.write(b"User-agent: *\nDisallow: /secret-area\n")
                return
            self.send_response(404)
            self.end_headers()

    srv = HTTPServer(("127.0.0.1", 0), PathHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        with tempfile.TemporaryDirectory() as td:
            node = CTFIntelligenceNode(base_root=Path(td))
            node._active_http_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(http.cookiejar.CookieJar()))
            store = CTFMemoryStore("PATH-TEST", base_root=Path(td))

            # 1. Non-gateway /w06/: /openapi.json resolves RFC 3986 first (origin + '/openapi.json')
            spec_w = CTFChallengeSpec(
                challenge_id="W06",
                project_id="PATH-TEST",
                title="Non-Gateway RFC3986",
                target_url=f"http://127.0.0.1:{port}/w06/",
                scope=CTFScopePolicy(authorized=True, allowed_origins=[f"http://127.0.0.1:{port}"], allow_network=True),
                budget=CTFBudget(max_http_requests=20, max_time_sec=10.0),
            )
            rw = node._safe_ctf_http_get_candidates("/openapi.json", spec_w, store, {"http_requests": 0})
            assert rw["status"] == 200
            assert rw["final_url"] == f"http://127.0.0.1:{port}/openapi.json"
            assert "/w06/openapi.json" not in seen_paths

            # 2. Gateway /c/LAB-901/: /c/LAB-901/robots.txt returns 404 -> falls back to origin + '/robots.txt'
            seen_paths.clear()
            spec_g = CTFChallengeSpec(
                challenge_id="LAB-901",
                project_id="PATH-TEST",
                title="Gateway 404 Fallback",
                target_url=f"http://127.0.0.1:{port}/c/LAB-901/",
                scope=CTFScopePolicy(authorized=True, allowed_origins=[f"http://127.0.0.1:{port}"], allow_network=True),
                budget=CTFBudget(max_http_requests=20, max_time_sec=10.0),
            )
            blobs, _tools, _evs, _note = node._strat_web_robots_js(spec_g, store, "t1", "CTF-01", {"http_requests": 0})
            assert "/c/LAB-901/robots.txt" in seen_paths
            assert "/robots.txt" in seen_paths
            assert seen_paths.index("/c/LAB-901/robots.txt") < seen_paths.index("/robots.txt")
            assert any("Disallow: /secret-area" in b[2] for b in blobs)

            # 3. Same 404 fallback inside investigate_web_ctf Step 7
            seen_paths.clear()
            cjar = http.cookiejar.CookieJar()
            opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cjar))
            blobs2, _t2, _e2, _n2 = investigate_web_ctf(
                spec=spec_g,
                store=store,
                http_opener=opener,
                cookie_jar=cjar,
                counters={"http_requests": 0, "tool_calls": 0, "rounds": 0},
                prior_blobs=[],
            )
            assert "/c/LAB-901/robots.txt" in seen_paths
            assert "/robots.txt" in seen_paths
            assert any("Disallow: /secret-area" in b[2] for b in blobs2)
    finally:
        srv.shutdown()
        srv.server_close()


def test_stage2_http_budget_reservation() -> None:
    hit_count = 0
    links = "".join(f'<a href="/c/LAB-777/page-{i}">p{i}</a>' for i in range(60))
    html_root = f"<html><body>{links}</body></html>".encode()

    class BudgetHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            nonlocal hit_count
            hit_count += 1
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            if self.path == "/c/LAB-777/":
                self.wfile.write(html_root)
            else:
                self.wfile.write(b"<html><body>ok</body></html>")

    srv = HTTPServer(("127.0.0.1", 0), BudgetHandler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        with tempfile.TemporaryDirectory() as td:
            node = CTFIntelligenceNode(base_root=Path(td))
            cjar = http.cookiejar.CookieJar()
            node._active_cookie_jar = cjar
            node._active_http_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cjar))
            store = CTFMemoryStore("BUDGET-RES-TEST", base_root=Path(td))
            spec = CTFChallengeSpec(
                challenge_id="LAB-777",
                project_id="BUDGET-RES-TEST",
                title="Budget Reservation Test",
                target_url=f"http://127.0.0.1:{port}/c/LAB-777/",
                scope=CTFScopePolicy(authorized=True, allowed_origins=[f"http://127.0.0.1:{port}"], allow_network=True),
                budget=CTFBudget(max_http_requests=30, max_time_sec=15.0),
            )
            counters = {"http_requests": 0, "tool_calls": 0, "rounds": 0}
            node._execute_strategy(
                strategy="web_interactive_ctf_investigator",
                spec=spec,
                inspection={"artifacts": [], "indicators": []},
                prior_blobs=[],
                store=store,
                task_id="t1",
                specialist_id="CTF-01",
                counters=counters,
            )
            # 30 * 0.60 = 18 cap -> at least 12 requests (40%) reserved for follow-up strategies!
            assert counters["http_requests"] == 18
            assert hit_count == 18
            assert (spec.budget.max_http_requests - counters["http_requests"]) >= 12
    finally:
        srv.shutdown()
        srv.server_close()
