#!/usr/bin/env python3
"""
STRIX CTF Intelligence Node — Multi-Signal Challenge Analyzer & Adaptive Strategy Planner
(`$STRIX_HOME/ctf/analyzer.py`).

Classifies challenges from artifact magic bytes, file structures, content patterns,
environment/URL signals, and descriptions (NEVER from title alone), and plans/revises
bounded solving strategies informed by `CTFKnowledgeEngine`.
"""
from __future__ import annotations

import binascii
import re
from pathlib import Path
from typing import Any

from .memory_store import CTFKnowledgeEngine, CTFMemoryStore
from .models import CATEGORY_TO_SPECIALIST, CTF_CATEGORIES, CTFChallengeSpec
from .tool_selector import CTFToolSelector

_WEB_DOMAIN_PATTERNS: tuple[tuple[str, str], ...] = (
    ("injection", r"\b(sql|sqli|union select|nosql|ssti|template injection|ldap|xpath|xxe|command injection)\b"),
    ("authentication", r"\b(login|password reset|brute|mfa|2fa|otp|credential|authn)\b"),
    ("authorization", r"\b(idor|access control|privilege|admin|rbac|role|bypass|forbidden)\b"),
    ("session_management", r"\b(session|cookie|set-cookie|csrf|fixation|logout)\b"),
    ("business_logic", r"\b(price|discount|coupon|cart|checkout|workflow|negative quantity|refund)\b"),
    ("browser_security", r"\b(xss|csp|cors|postmessage|clickjack|same-site|dom|iframe)\b"),
    ("file_processing", r"\b(upload|path traversal|\.\./|zip slip|exif|svg|filename|mime)\b"),
    ("http_behavior", r"\b(smuggl|request header|host header|crlf|redirect|method override|http/)\b"),
    ("rest_api", r"\b(/api|openapi|swagger|rest|endpoint|json|patch|put)\b"),
    ("graphql", r"\b(graphql|__schema|introspection|mutation|query\s*\{)\b"),
    ("jwt", r"\b(jwt|json web token|alg[\"':=\s]+none|hs256|rs256|bearer\s+eyJ|eyJ[A-Za-z0-9_-]{8,})\b"),
    ("federated_identity", r"\b(oauth|oidc|openid|saml|assertion|state=|redirect_uri|jwks)\b"),
    ("websockets", r"\b(websocket|ws://|wss://|socket\.io|upgrade:\s*websocket)\b"),
    ("race_conditions", r"\b(race|concurrent|toctou|parallel|double spend)\b"),
    ("cache_behavior", r"\b(cache|x-cache|vary|cache-control|etag|surrogate|poisoning)\b"),
    ("information_disclosure", r"\b(robots\.txt|sitemap|\.git|\.env|backup|\.map|source map|stack trace|debug|comment)\b"),
    ("security_misconfiguration", r"\b(default creds|directory listing|cors \*|verbose error|misconfig)\b"),
    ("cryptographic_weakness", r"\b(ecb|cbc|padding oracle|weak random|md5|sha1|hardcoded secret|mac)\b"),
    ("cloud_emulation", r"\b(s3|bucket|presigned|metadata|169\.254|iam|cloud storage)\b"),
    ("ai_security", r"\b(prompt injection|system prompt|llm|chatbot|ai assistant|tool call)\b"),
    ("multi_stage_web", r"\b(chain|pivot|multi-stage|stage 2|then decrypt|decode token)\b"),
)

_MAGIC_SIGNATURES: tuple[tuple[bytes, str, str], ...] = (
    (b"\x7fELF", "elf_binary", "reverse_engineering"),
    (b"MZ", "pe_binary", "reverse_engineering"),
    (b"\x89PNG\r\n\x1a\n", "png_image", "steganography"),
    (b"\xff\xd8\xff", "jpeg_image", "steganography"),
    (b"BM", "bmp_image", "steganography"),
    (b"GIF8", "gif_image", "steganography"),
    (b"\xd4\xc3\xb2\xa1", "pcap_le", "network_analysis"),
    (b"\xa1\xb2\xc3\xd4", "pcap_be", "network_analysis"),
    (b"\x0a\x0d\x0d\x0a", "pcapng", "network_analysis"),
    (b"PK\x03\x04", "zip_archive", "digital_forensics"),
    (b"\x1f\x8b", "gzip_archive", "digital_forensics"),
    (b"%PDF-", "pdf_document", "digital_forensics"),
    (b"\x27\x05\x19\x56", "uimage_firmware", "reverse_engineering"),
    (b"SQLite format 3\x00", "sqlite3_database", "digital_forensics"),
    (b"\x37\x7f\x06\x82", "sqlite_wal", "digital_forensics"),
    (b"\x37\x7f\x06\x83", "sqlite_wal", "digital_forensics"),
    (b"\x00asm", "wasm_binary", "reverse_engineering"),
    (b"\xca\xfe\xba\xbe", "java_class", "reverse_engineering"),
    (b"dex\n", "dex_bytecode", "reverse_engineering"),
    (b"\xfe\xed\xfa\xcf", "macho_binary", "reverse_engineering"),
    (b"\xcf\xfa\xed\xfe", "macho_binary", "reverse_engineering"),
)

MAX_INSPECTION_CACHE = 128


class CTFChallengeAnalyzer:
    """Inspects supplied artifacts and environment to build multi-signal classification and clue map."""

    _INSPECTION_CACHE: dict[tuple[str, int, int], dict[str, Any]] = {}

    def inspect_artifacts(
        self,
        spec: CTFChallengeSpec,
        store: CTFMemoryStore,
        tools: CTFToolSelector,
    ) -> dict[str, Any]:
        artifacts_info: list[dict[str, Any]] = []
        missing_or_invalid: list[dict[str, str]] = []
        indicators: list[str] = []

        for raw_p in spec.artifact_paths:
            p = Path(raw_p)
            if not p.exists():
                missing_or_invalid.append({"path": str(raw_p), "reason": "file_not_found"})
                continue
            if not p.is_file():
                missing_or_invalid.append({"path": str(raw_p), "reason": "not_a_regular_file"})
                continue
            st = p.stat()
            size = st.st_size
            if size == 0:
                missing_or_invalid.append({"path": str(raw_p), "reason": "empty_zero_byte_file"})
                continue

            cache_key = (str(p.resolve()), size, int(getattr(st, "st_mtime_ns", int(st.st_mtime * 1e9))))
            cached_art = self._INSPECTION_CACHE.get(cache_key)
            if cached_art is not None:
                info = dict(cached_art["info"])
                info["path"] = str(p)
                indicators.extend(cached_art.get("local_indicators") or [])
                artifacts_info.append(info)
                store.kg_upsert_node(
                    spec.challenge_id,
                    f"art:{p.name}",
                    "Artifact",
                    f"{p.name} ({info['signature_kind']}, {size}B)",
                    {k: v for k, v in info.items() if k != "text_preview"},
                )
                store.kg_add_edge(spec.challenge_id, f"chal:{spec.challenge_id}", "CONTAINS_ARTIFACT", f"art:{p.name}")
                continue

            local_inds: list[str] = []
            raw_bytes = p.read_bytes()[:262144]
            full_size = size
            sig_kind = "unknown_binary"
            sig_cat_hint = ""
            for magic, kind, cat_h in _MAGIC_SIGNATURES:
                if raw_bytes.startswith(magic):
                    sig_kind = kind
                    sig_cat_hint = cat_h
                    local_inds.append(kind)
                    break

            # Detect trailing EOF data on PNG / JPEG images (strong forensics/stego clue!)
            has_eof_trailer = False
            eof_offset = 0
            if sig_kind == "png_image":
                iend = raw_bytes.find(b"IEND")
                if iend != -1 and iend + 8 < len(raw_bytes):
                    has_eof_trailer = True
                    eof_offset = iend + 8
                    local_inds.append("appended_data")
            elif sig_kind == "jpeg_image":
                ffd9 = raw_bytes.find(b"\xff\xd9")
                if ffd9 != -1 and ffd9 + 2 < len(raw_bytes):
                    has_eof_trailer = True
                    eof_offset = ffd9 + 2
                    local_inds.append("appended_data")

            # Check if file is UTF-8 zero-width stego text or mostly printable ASCII text
            sample_text = ""
            is_text = False
            if sig_kind == "unknown_binary":
                if any(zw in raw_bytes for zw in (b"\xe2\x80\x8b", b"\xe2\x80\x8c", b"\xe2\x80\x8d", b"\xef\xbb\xbf")):
                    is_text = True
                    sig_kind = "utf8_zerowidth_text"
                    sample_text = raw_bytes[:32768].decode("utf-8", errors="ignore")
                    local_inds.append("zero_width_stego")
                else:
                    printable = sum(1 for b in raw_bytes[:4096] if b in (9, 10, 13) or 32 <= b <= 126)
                    if raw_bytes and (printable / min(len(raw_bytes), 4096)) >= 0.85:
                        is_text = True
                        sig_kind = "ascii_text"
                        sample_text = raw_bytes[:32768].decode("utf-8", errors="ignore")
                        local_inds.append("text_artifact")
                        ws_lines = sum(
                            1 for ln in sample_text.splitlines()
                            if (len(ln) - len(ln.rstrip(" \t"))) >= 2 and set(ln[len(ln.rstrip(" \t")):]) <= {" ", "\t"}
                        )
                        if ws_lines >= 4 or re.search(r"^[ \t]{16,}$", sample_text, re.M):
                            local_inds.append("whitespace_stego")
                        if re.search(r"^[A-Za-z0-9+/=\s]{16,}$", sample_text.strip()):
                            local_inds.append("base64")
                        if re.search(r"^[0-9a-fA-F\s]{16,}$", sample_text.strip()):
                            local_inds.append("hex")
                        if (re.search(r"\b(?:n|modulus)\s*[:=]\s*(?:0x[0-9a-fA-F]+|\d{6,})", sample_text, re.I) and re.search(r"\be\s*[:=]\s*\d+", sample_text, re.I)) or "BEGIN PUBLIC KEY" in sample_text:
                            local_inds.append("rsa")
                        if "eyJ" in sample_text and re.search(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", sample_text):
                            local_inds.append("jwt")
                        if re.search(r"openapi|swagger|graphql|__schema", sample_text, re.I):
                            local_inds.append("web_api_spec")
                    if re.search(r"\b(?:cipher|xor|rot13|caesar|key|encrypt|decrypt|shift|hash|rc4)\b", sample_text, re.I):
                        local_inds.append("ciphertext")
                    if re.search(r"^\s*(?:def |import |#include|int main|#!/bin/|function |const |var |let |unsigned char)", sample_text, re.M):
                        local_inds.append("source_code")

            # Run real `file` utility if installed for authoritative magic classification
            file_out = ""
            f_res = tools.run_safe_tool(
                tool_name="file",
                args=["-b", str(p)],
                store=store,
                challenge_id=spec.challenge_id,
                specialist_id="CTF-00",
                budget=spec.budget,
            )
            if f_res.get("ok"):
                file_out = f_res["stdout"].strip()
                if "ELF" in file_out:
                    sig_kind = "elf_binary"
                    local_inds.append("elf")
                elif "PNG image" in file_out:
                    sig_kind = "png_image"
                    local_inds.append("png")
                elif "PCAP" in file_out or "capture file" in file_out.lower():
                    sig_kind = "pcap_le"
                    local_inds.append("pcap")
                elif "Zip archive" in file_out:
                    sig_kind = "zip_archive"
                    local_inds.append("zip")

            # Detect corrupt image/archive header mismatches (e.g. .png extension without PNG magic!)
            ext = p.suffix.lower()
            name_low = p.name.lower()
            if ext == ".wasm" or sig_kind == "wasm_binary":
                local_inds.append("wasm")
            elif ext == ".class" or sig_kind == "java_class":
                local_inds.append("java_class")
            elif ext == ".apk":
                local_inds.append("apk")
            elif ext == ".dex" or sig_kind == "dex_bytecode":
                local_inds.append("dex")
            elif ext == ".wal" or name_low.endswith("-wal") or sig_kind == "sqlite_wal":
                local_inds.append("sqlite_wal")
            elif ext in (".yaml", ".yml", ".tf") or name_low.startswith("dockerfile"):
                local_inds.append("cloud_config")
                if name_low.startswith("dockerfile"):
                    local_inds.append("dockerfile")
            elif ext in (".bf", ".b", ".ook"):
                local_inds.append("esolang_bf_ook")
            if ".git" in p.parts:
                local_inds.append("git_artifact")
            if is_text and sample_text:
                if "Ook." in sample_text or "Ook!" in sample_text or "Ook?" in sample_text:
                    local_inds.append("esolang_bf_ook")
                else:
                    _bf_stripped = sample_text.strip()
                    if len(_bf_stripped) >= 12 and sum(1 for ch in _bf_stripped if ch in "><+-.,[]") / len(_bf_stripped) >= 0.85:
                        local_inds.append("esolang_bf_ook")
                if ("apiVersion:" in sample_text and "kind:" in sample_text) or ('"Statement"' in sample_text and ('"Effect"' in sample_text or '"Action"' in sample_text)) or ("FROM " in sample_text and ("RUN " in sample_text or "ENV " in sample_text or "CMD " in sample_text)):
                    local_inds.append("cloud_config")
                    if '"Statement"' in sample_text and ('"Effect"' in sample_text or '"Action"' in sample_text):
                        local_inds.append("iam_policy")
                    if "FROM " in sample_text and ("RUN " in sample_text or "ENV " in sample_text or "CMD " in sample_text):
                        local_inds.append("dockerfile")
                if sample_text.lstrip().startswith("ref: refs/") or re.search(r"\[core\]\s+repositoryformatversion", sample_text):
                    local_inds.append("git_artifact")
            is_corrupt_header = (
                (ext == ".png" and sig_kind not in ("png_image",))
                or (ext in (".jpg", ".jpeg") and sig_kind not in ("jpeg_image",))
                or (ext in (".pcap", ".pcapng") and sig_kind not in ("pcap_le", "pcap_be", "pcapng"))
            )
            if is_corrupt_header:
                local_inds.append("header_mismatch_or_corrupt")

            info = {
                "path": str(p),
                "name": p.name,
                "extension": ext,
                "size_bytes": full_size,
                "signature_kind": sig_kind,
                "signature_category_hint": sig_cat_hint,
                "file_command_output": file_out,
                "is_text": is_text,
                "has_eof_trailer": has_eof_trailer,
                "eof_offset": eof_offset,
                "is_corrupt_header": is_corrupt_header,
                "text_preview": sample_text[:1200] if is_text else "",
            }
            while len(self._INSPECTION_CACHE) >= MAX_INSPECTION_CACHE:
                self._INSPECTION_CACHE.pop(next(iter(self._INSPECTION_CACHE)))
            self._INSPECTION_CACHE[cache_key] = {"info": dict(info), "local_indicators": list(local_inds)}
            indicators.extend(local_inds)
            artifacts_info.append(info)
            store.kg_upsert_node(
                spec.challenge_id,
                f"art:{p.name}",
                "Artifact",
                f"{p.name} ({sig_kind}, {full_size}B)",
                {k: v for k, v in info.items() if k != "text_preview"},
            )
            store.kg_add_edge(spec.challenge_id, f"chal:{spec.challenge_id}", "CONTAINS_ARTIFACT", f"art:{p.name}")

        # Cross-file relationship detection (Section 06 / 09 / 15)
        relationships: list[dict[str, Any]] = []
        if len(artifacts_info) >= 2:
            indicators.append("multi_file")
            names_low = [a["name"].lower() for a in artifacts_info]
            has_key = any(any(k in n for k in ("key", "secret", "pass", "wordlist", "iv", "hint", "pub")) for n in names_low)
            has_cipher = any(any(k in n for k in ("ciph", "enc", "xor", "ct", "msg", "data", "payload", "flag")) or a["signature_kind"] in ("unknown_binary", "zip_archive") for a, n in zip(artifacts_info, names_low))
            if has_key and has_cipher:
                relationships.append({"type": "key_cipher_pair", "files": [a["name"] for a in artifacts_info[:6]]})
                indicators.append("key_cipher_pair")
            if any(a["signature_kind"] in ("png_image", "jpeg_image", "wav", "zip_archive", "pcap_le") for a in artifacts_info) and any(a["is_text"] for a in artifacts_info):
                relationships.append({"type": "binary_plus_context", "files": [a["name"] for a in artifacts_info[:6]]})

        return {
            "artifacts": artifacts_info,
            "missing_or_invalid": missing_or_invalid,
            "indicators": sorted(set(indicators)),
            "multi_file_relationships": relationships,
            "has_valid_inputs": bool(artifacts_info or spec.target_url),
        }

    def classify_challenge(
        self,
        spec: CTFChallengeSpec,
        inspection: dict[str, Any],
    ) -> dict[str, Any]:
        """
        Multi-signal challenge classification using artifacts, magic bytes, live URL,
        description, and structural clues — NEVER relying on title alone.
        """
        scores: dict[str, float] = {cat: 0.0 for cat in CTF_CATEGORIES}
        reasons: list[str] = []

        desc_low = str(spec.description or "").lower()
        title_low = str(spec.title or "").lower()
        indicators = set(inspection.get("indicators") or [])
        artifacts = list(inspection.get("artifacts") or [])

        # 1. Environment / URL signal (strongest for Web)
        if spec.target_url and spec.target_url.startswith(("http://", "https://")):
            scores["web_exploitation"] += 6.0
            reasons.append("Authorized HTTP service target supplied -> web_exploitation (+6.0)")

        # 2. Artifact magic-byte & structural signals (high weight — supersedes title!)
        for art in artifacts:
            sk = art["signature_kind"]
            if sk in ("elf_binary", "pe_binary"):
                if re.search(r"\b(bof|overflow|rop|pwn|shellcode|canary|ret2|format string)\b", desc_low):
                    scores["binary_exploitation"] += 6.5
                    scores["reverse_engineering"] += 3.0
                    reasons.append(f"Binary artifact {art['name']} + pwn cues -> binary_exploitation")
                else:
                    scores["reverse_engineering"] += 6.5
                    scores["binary_exploitation"] += 2.0
                    reasons.append(f"Compiled binary artifact {art['name']} ({sk}) -> reverse_engineering (+6.5)")
            elif sk in ("pcap_le", "pcap_be", "pcapng"):
                scores["network_analysis"] += 7.0
                reasons.append(f"Packet capture artifact {art['name']} ({sk}) -> network_analysis (+7.0)")
            elif sk in ("png_image", "jpeg_image", "bmp_image", "gif_image"):
                if art.get("has_eof_trailer") and re.search(r"\b(forensic|carv|extract|corrupt|embed|append|hidden file|archive)\b", desc_low):
                    scores["digital_forensics"] += 6.0
                    scores["steganography"] += 4.0
                    reasons.append(f"Image {art['name']} with appended EOF data + forensics cues -> digital_forensics")
                elif re.search(r"\b(stego|lsb|hidden in image|pixel|exif|conceal|secret message in image)\b", desc_low):
                    scores["steganography"] += 6.5
                    scores["digital_forensics"] += 3.5
                    reasons.append(f"Image {art['name']} + stego cues -> steganography (+6.5)")
                elif art.get("has_eof_trailer"):
                    scores["digital_forensics"] += 5.5
                    scores["steganography"] += 4.5
                    reasons.append(f"Image {art['name']} has trailing EOF payload -> digital_forensics (+5.5)")
                else:
                    scores["steganography"] += 5.5
                    scores["digital_forensics"] += 3.0
                    reasons.append(f"Image artifact {art['name']} ({sk}) -> steganography (+5.5)")
            elif sk in ("zip_archive", "gzip_archive", "pdf_document"):
                scores["digital_forensics"] += 6.0
                reasons.append(f"Archive/document artifact {art['name']} ({sk}) -> digital_forensics (+6.0)")
            elif sk == "utf8_zerowidth_text":
                scores["steganography"] += 7.5
                reasons.append(f"Text artifact {art['name']} contains UTF-8 zero-width Unicode stego -> steganography (+7.5)")
            elif sk == "ascii_text":
                tp = art.get("text_preview", "")
                if any(ch in tp for ch in ("\u200b", "\u200c", "\u200d", "\ufeff")):
                    scores["steganography"] += 6.5
                    reasons.append(f"Text artifact {art['name']} contains zero-width Unicode characters -> steganography (+6.5)")
                elif "whitespace_stego" in indicators:
                    scores["steganography"] += 7.0
                    reasons.append(f"Text artifact {art['name']} contains trailing/pure whitespace binary stego -> steganography (+7.0)")
                elif any(k in tp for k in ("String.fromCharCode", "atob(", "function verify", "def check_flag")):
                    scores["reverse_engineering"] += 5.5
                    reasons.append(f"Script artifact {art['name']} contains obfuscated verification logic -> reverse_engineering (+5.5)")
                elif any(k in indicators for k in ("rsa", "base64", "hex", "ciphertext")):
                    scores["cryptography"] += 5.5
                    reasons.append(f"Text artifact {art['name']} exhibits crypto/encoding pattern -> cryptography (+5.5)")
                elif "source_code" in indicators and re.search(r"\b(reverse|crackme|check_flag|obfuscat|deobfuscat|xor)\b", tp.lower() + " " + desc_low):
                    scores["reverse_engineering"] += 5.0
                    reasons.append(f"Source code artifact {art['name']} with check logic -> reverse_engineering (+5.0)")
                elif re.search(r"\b(syslog|audit|auth\.log|cron|sudoers|passwd|linux|bash)\b", tp.lower() + " " + desc_low):
                    scores["linux_system"] += 4.5
                elif re.search(r"\b(whois|geolocation|username|profile|metadata|osint|public record)\b", desc_low):
                    scores["osint"] += 4.5
            elif art.get("name", "").lower().endswith(".wav"):
                scores["steganography"] += 6.0
                reasons.append(f"Audio WAV artifact {art['name']} -> steganography (+6.0)")
            elif art.get("name", "").lower().endswith(".pyc"):
                scores["reverse_engineering"] += 6.5
                reasons.append(f"Python bytecode artifact {art['name']} -> reverse_engineering (+6.5)")
            elif sk in ("wasm_binary", "java_class", "dex_bytecode") or art.get("extension") in (".wasm", ".class", ".apk", ".dex"):
                scores["reverse_engineering"] += 6.5
                reasons.append(f"Bytecode/VM artifact {art['name']} ({sk}) -> reverse_engineering (+6.5)")
            elif sk == "sqlite_wal" or art.get("extension") == ".wal" or art.get("name", "").lower().endswith("-wal"):
                scores["digital_forensics"] += 6.5
                reasons.append(f"SQLite WAL artifact {art['name']} -> digital_forensics (+6.5)")
            elif "git_artifact" in indicators and ".git" in str(art.get("path", "")):
                scores["digital_forensics"] += 5.5
                reasons.append(f"Git repository artifact {art['name']} -> digital_forensics (+5.5)")

        # 3. Description behavioral keywords (never title alone!)
        kw_map = {
            "web_exploitation": (r"\b(http|cookie|header|login|api|endpoint|web|robots\.txt|html|javascript|sql|xss)\b", 2.5),
            "cryptography": (r"\b(cipher|encrypt|decrypt|rsa|aes|xor|rot13|caesar|base64|hash|modulus|prime|vigenere)\b", 3.0),
            "digital_forensics": (r"\b(forensic|carv|binwalk|memory dump|disk image|deleted|appended|magic bytes|evidence|pcap)\b", 2.5),
            "reverse_engineering": (r"\b(reverse|disassembl|decompile|elf|binary|crackme|ghidra|radare2|objdump|obfuscat)\b", 2.5),
            "binary_exploitation": (r"\b(pwn|buffer overflow|rop|shellcode|ret2libc|heap|canary|nx|aslr)\b", 3.0),
            "linux_system": (r"\b(linux|suid|cron|bash|permission|privilege|systemd|kernel|shell)\b", 2.5),
            "network_analysis": (r"\b(pcap|wireshark|tshark|packet|dns|tcp stream|network capture|traffic)\b", 3.0),
            "steganography": (r"\b(stego|steganography|lsb|pixel|exif|steghide|hidden in (?:the )?(?:image|audio|png|bmp))\b", 3.0),
            "osint": (r"\b(osint|geolocation|social media|public record|archive|attribution)\b", 3.0),
            "programming_algorithmic": (r"\b(algorithm|dynamic programming|graph|maze|parse|compute|math puzzle|script)\b", 2.5),
        }
        for cat, (pat, wt) in kw_map.items():
            if re.search(pat, desc_low):
                scores[cat] += wt
                reasons.append(f"Description matched {cat} (+{wt})")

        # Light tie-breaker from explicit category_hint if valid
        if spec.category_hint in scores:
            scores[spec.category_hint] += 1.5
            reasons.append(f"Explicit category_hint '{spec.category_hint}' (+1.5)")

        # Mild secondary signal from title ONLY as tiebreaker (max +0.5, NEVER sole driver)
        for cat, (pat, _) in kw_map.items():
            if re.search(pat, title_low):
                scores[cat] += 0.5

        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        top_cat, top_score = ranked[0]
        if top_score <= 0.5:
            top_cat = "miscellaneous"
            conf = 0.45
        else:
            total_s = sum(v for _, v in ranked if v > 0) or 1.0
            conf = round(min(0.98, max(0.50, top_score / max(top_score + 2.0, total_s * 0.75))), 2)

        secondary = [cat for cat, sc in ranked[1:3] if sc >= 2.0]

        # Extract fine-grained Web/CTF weakness domains (Section 04)
        combined_probe = " ".join([
            desc_low,
            title_low,
            str(spec.target_url or "").lower(),
            " ".join(str(a.get("text_preview") or "").lower() for a in artifacts[:6]),
            " ".join(indicators),
        ])
        weakness_domains: list[str] = []
        for dom, pat in _WEB_DOMAIN_PATTERNS:
            if re.search(pat, combined_probe, re.I):
                weakness_domains.append(dom)

        # Estimate difficulty & multi-stage prerequisites (Section 06)
        multi_rel = list(inspection.get("multi_file_relationships") or [])
        stages_expected = 1
        prerequisites: list[str] = []
        if spec.multi_stage_expected or len(secondary) >= 1 or multi_rel or "multi_stage_web" in weakness_domains:
            stages_expected = 2
            prerequisites.append("Extract/decode intermediate artifact or web surface before final verification")
        if any(a.get("has_eof_trailer") for a in artifacts) and any(k in indicators for k in ("ciphertext", "xor", "rsa", "base64", "hex")):
            stages_expected = max(stages_expected, 3)
            prerequisites.append("Carve EOF/archive payload -> extract inner artifact -> break encoding/cipher layer")
        if spec.difficulty_hint in ("Beginner", "Intermediate", "Advanced", "Expert", "Insane", "Titan"):
            est_diff = spec.difficulty_hint
        elif stages_expected >= 3 or (len(artifacts) >= 3 and len(secondary) >= 2):
            est_diff = "Insane"
        elif stages_expected >= 2 or len(weakness_domains) >= 3:
            est_diff = "Advanced"
        elif top_score >= 6.0 and not secondary:
            est_diff = "Beginner"
        else:
            est_diff = "Intermediate"

        alt_explanations = [
            f"Secondary hypothesis domain '{sc_cat}' could hold a nested or companion stage."
            for sc_cat in secondary
        ]
        if not spec.expected_flag_sha256 and not spec.scope.validation_endpoint and not callable(spec.validation_callback):
            alt_explanations.append("No authoritative oracle supplied; discovered flags remain CANDIDATE unless validated.")

        obj_summary = (
            spec.description.strip()[:260]
            or (f"Investigate authorized target {spec.target_url} for {top_cat} weaknesses." if spec.target_url
                else f"Inspect {len(artifacts)} supplied artifact(s) for {top_cat} evidence and verifiable flags.")
        )

        return {
            "category": top_cat,
            "confidence": conf,
            "secondary_categories": secondary,
            "scores": {k: round(v, 2) for k, v in ranked if v > 0},
            "reasons": reasons[:10],
            "weakness_domains": weakness_domains,
            "objective_summary": obj_summary,
            "estimated_difficulty": est_diff,
            "stages_expected": stages_expected,
            "stage_prerequisites": prerequisites,
            "alternative_explanations": alt_explanations,
        }


class CTFStrategyPlanner:
    """Generates and revises bounded solving hypotheses informed by CTFKnowledgeEngine & observed evidence."""

    def build_initial_plan(
        self,
        spec: CTFChallengeSpec,
        classification: dict[str, Any],
        inspection: dict[str, Any],
        knowledge: CTFKnowledgeEngine,
    ) -> dict[str, Any]:
        cat = classification["category"]
        indicators = list(inspection.get("indicators") or [])
        weakness_domains = list(classification.get("weakness_domains") or [])
        multi_rel = list(inspection.get("multi_file_relationships") or [])
        prior_lessons = knowledge.retrieve_relevant_knowledge(cat, indicators, limit=4)
        primary_spec = CATEGORY_TO_SPECIALIST.get(cat, "CTF-10")
        profile = str(getattr(spec, "investigation_profile", "standard") or "standard").lower()

        hyps: list[dict[str, Any]] = []
        seen_strats: set[str] = set()

        def _add(
            title: str,
            strategy: str,
            spec_id: str,
            priority: int,
            rationale: str,
            round_num: int = 1,
            depends_on: str = "",
        ) -> None:
            if strategy in seen_strats:
                return
            seen_strats.add(strategy)
            hyps.append({
                "challenge_id": spec.challenge_id,
                "category": cat,
                "title": title,
                "strategy": strategy,
                "specialist_id": spec_id,
                "priority": priority,
                "round_num": round_num,
                "status": "pending",
                "rationale": rationale,
                "selection_reason": rationale,
                "depends_on_strategy": depends_on,
            })

        # Multi-file key/ciphertext cross-correlation first whenever companion files exist
        if multi_rel or len(spec.artifact_paths) >= 2:
            _add(
                "Cross-correlate multi-file artifacts (companion keys/wordlists/ciphertexts/public keys)",
                "multifile_cross_correlate",
                primary_spec,
                98,
                f"Detected {len(spec.artifact_paths)} related artifacts ({', '.join(r['type'] for r in multi_rel) or 'multi_file'}); correlate companion keys, wordlists, and payloads before isolated brute force.",
            )

        if cat == "web_exploitation" or (spec.target_url and "web_api_spec" in indicators):
            if spec.target_url:
                _add(
                    "Interactive Web CTF Investigator (Forms, APIs, GraphQL, JWT, WS, Race & Control Audit)",
                    "web_interactive_ctf_investigator",
                    "CTF-01",
                    99,
                    "Runs path-prefix-aware interactive form/JSON/header/method/GraphQL/WS/JWT/IDOR/TOCTOU/audit-verify investigation strictly within scope.",
                )
            _add("Inspect authorized HTTP root, response headers, cookies & HTML comments", "web_http_header_cookie_audit", "CTF-01", 97, "Web flags frequently appear in custom headers, Base64/JWT cookies, CORS/cache metadata, or HTML comments.")
            _add("Inspect robots.txt, linked JS/JSON routes & hidden endpoints within allowed origin", "web_robots_js_endpoint_audit", "CTF-01", 96, "Crawl linked scripts, source maps, and secondary routes first so deep auditors examine complete app responses.")
            _add(
                f"Deep Web CTF surface & API audit ({', '.join(weakness_domains[:4]) or 'REST/GraphQL/JWT/SourceMap'})",
                "web_ctf_deep_surface_audit",
                "CTF-01",
                95,
                f"Evidence-driven probe for GraphQL introspection, OpenAPI/Swagger, JWT alg:none/weak HMAC, source maps, CORS/cache & disclosure clues within scope.",
            )
            _add("Pro Web CTF audit: JWT decode, JS/HTML comments, hidden endpoints & cookie decoding", "web_jwt_source_api_audit", "CTF-01", 93, "Automatically decodes JWTs/cookies and audits authorized endpoints (/robots.txt, /sitemap.xml, /.well-known, JS routes).")
            _add("Decode discovered web cookies/tokens/encoded API fields (Stage 2 correlation)", "crypto_classical_modern_suite", "CTF-02", 84, "Cross-specialist multi-layer decode of extracted web tokens, JWT payloads, and API responses.", round_num=2, depends_on="web_ctf_deep_surface_audit")
        elif cat == "cryptography":
            _add("Pro Crypto Suite: Recursive multi-layer decode, repeating-key XOR crib, Vigenere & weak/PEM RSA", "crypto_classical_modern_suite", "CTF-02", 97, "Solves layered encodings, XOR cribs, Vigenere, PEM public-key RSA, Hastad broadcast, Fermat, Wiener, and Pollard rho.")
            _add("Multi-layer encoding decode (Base64/Base32/Base85/Hex/Binary/URL)", "crypto_multi_layer_decode", "CTF-02", 92, "Layered encodings are common fast first steps in crypto challenges.")
            if profile != "quick" or any(k in indicators for k in ("ciphertext", "text_artifact")):
                _add("Classical cipher analysis (ROT13/Caesar 25-shift sweep & Atbash)", "crypto_caesar_rot_sweep", "CTF-02", 89, "Test all Caesar shifts and score outputs against flag/English patterns.")
            _add("Single-byte & repeating-key XOR recovery + small-parameter RSA check", "crypto_xor_and_rsa_analysis", "CTF-02", 86, "Recover XOR-masked flags or small-e/factorable RSA ciphertexts.", round_num=2, depends_on="crypto_classical_modern_suite")
        elif cat == "digital_forensics":
            _add("Pro Deep Forensics: Magic-byte mismatch, nested ZIP/GZIP/TAR/PDF/SQLite/Git & pure-Python PCAP", "forensics_deep_artifact_audit", "CTF-03", 97, "Handles disguised extensions, nested archives, PDF FlateDecode streams, SQLite all-table dumps, Git refs, and PCAPs.")
            _add("Static file signature, strings, exiftool & EOF trailer extraction", "forensics_strings_meta_eof", "CTF-03", 93, "Extract appended payloads after PNG IEND / JPEG FFD9 and readable strings.")
            _add("Embedded archive carving & binwalk/ZIP/zlib decompression", "forensics_carve_and_decompress", "CTF-03", 89, "Inspect embedded ZIP/gzip/zlib streams safely inside isolated temp dir.")
            _add("Decode recovered forensic blobs via Pro Crypto & Web/JWT Suite (Stage 2)", "crypto_classical_modern_suite", "CTF-02", 83, "Extracted forensic fragments are often Base64/Hex/XOR/RSA encoded.", round_num=2, depends_on="forensics_deep_artifact_audit")
        elif cat == "steganography":
            _add("Pro Stego Suite: Zero-width Unicode, whitespace, PNG zTXt/tEXt/iTXt, multi-channel/MSB LSB & WAV 1/2-bit LSB", "stego_advanced_extract", "CTF-08", 97, "Checks invisible Unicode, whitespace stego, compressed PNG chunks, R/G/B/A/RGB/BGR LSBs (LSB/MSB), and WAV audio LSBs.")
            _add("Inspect image EXIF metadata, PNG text chunks (tEXt/zTXt/iTXt) & EOF trailers", "stego_metadata_chunks_eof", "CTF-08", 92, "Check metadata and trailing bytes before pixel-level extraction.")
            if profile != "quick":
                _add("Extract RGB least-significant-bit (LSB) bitstream from PNG/BMP image", "stego_lsb_extract", "CTF-08", 89, "Recover ASCII/flag payloads hidden in RGB pixel LSBs.")
            _add("Decode extracted stego payloads via Pro Crypto & Forensics (Stage 2)", "crypto_classical_modern_suite", "CTF-02", 81, "Decode encoded payloads discovered inside stego channels.", round_num=2, depends_on="stego_advanced_extract")
        elif cat == "reverse_engineering":
            _add("Pro RE Deobfuscator: Python .pyc disasm/list-comp, JS fromCharCode/atob, C byte arrays & XOR/shift", "re_script_bytecode_audit", "CTF-04", 97, "Safely disassembles .pyc bytecode and statically deobfuscates JS/Python/C flag arrays without host execution.")
            _add("Static ELF/binary inspection (file, readelf, nm, strings, objdump — zero host exec)", "re_static_binary_inspect", "CTF-04", 93, "Safely inspect symbols, sections, strings, and disassembly without host execution.")
            _add("Static .rodata / source XOR & shift deobfuscation", "re_static_deobfuscate", "CTF-04", 89, "Recover obfuscated/XORed flag arrays from .rodata or challenge script.")
            _add("Fallback layered encoding decode on extracted binary strings", "crypto_classical_modern_suite", "CTF-02", 81, "Decode Base64/Hex blobs embedded in binary sections.", round_num=2, depends_on="re_script_bytecode_audit")
        elif cat == "binary_exploitation":
            _add("Pro Binary/Pwn Static Triage: ELF mitigations (NX/PIE/Canary/RELRO), unsafe imports & win symbols", "pwn_binary_triage_helper", "CTF-05", 97, "Profiles binary security mitigations and win/flag function addresses safely without host execution.")
            _add("Static binary mitigation & symbol profile (checksec, readelf, nm, strings)", "re_static_binary_inspect", "CTF-05", 92, "Profile NX/PIE/Canary/RELRO and unsafe functions safely via static tools.")
            _add("Static .rodata / disassembly logic inspection", "re_static_deobfuscate", "CTF-04", 86, "Check for hardcoded or lightly obfuscated verification logic.")
        elif cat == "network_analysis":
            _add("Pro Pure-Python PCAP/PCAPNG packet, HTTP, DNS & TCP reassembly extractor", "forensics_deep_artifact_audit", "CTF-07", 97, "Parses PCAP/PCAPNG packets directly in Python even when tshark is unavailable.")
            _add("tshark protocol hierarchy, HTTP/DNS field extraction & payload strings", "net_tshark_extract", "CTF-07", 93, "Extract HTTP URIs/bodies, DNS labels, and TCP payloads via tshark.")
            _add("Decode captured network payloads (Base64/Hex/XOR/JWT)", "crypto_classical_modern_suite", "CTF-02", 85, "Exfiltrated traffic payloads are frequently encoded.", round_num=2, depends_on="forensics_deep_artifact_audit")
        elif cat == "osint":
            _add("Pro OSINT Metadata Intel: EXIF/GPS, PDF properties, emails, URLs & hashes", "osint_metadata_intel", "CTF-09", 96, "Extracts metadata and OSINT clues strictly from authorized challenge artifacts.")
            _add("General static artifact & string inspection", "forensics_strings_meta_eof", "CTF-03", 88, "Extract readable strings and hidden text.")
            _add("Decode recovered metadata strings", "crypto_classical_modern_suite", "CTF-02", 82, "Decode Base64/Hex/ROT metadata clues.", round_num=2, depends_on="osint_metadata_intel")
        else:
            _add("Pro Multi-Layer Crypto & Encoding Sweep", "crypto_classical_modern_suite", "CTF-02", 95, "Check for layered encodings, XOR cribs, Vigenere, or weak RSA.")
            _add("Pro Deep Forensics & Archive/PCAP Scan", "forensics_deep_artifact_audit", primary_spec, 91, "Check magic bytes, nested archives, SQLite DBs, PDFs, PCAPs, and scripts.")
            _add("Pro Stego (Zero-Width / Whitespace / PNG / WAV)", "stego_advanced_extract", "CTF-08", 88, "Check invisible stego channels in miscellaneous files.")
            _add("Pro RE Script & Bytecode Audit", "re_script_bytecode_audit", "CTF-04", 84, "Check obfuscated JS/Python/C byte arrays.")

        # Secondary-category cross-specialist follow-up for multi-category challenges
        for sec_cat in (classification.get("secondary_categories") or [])[:1]:
            if sec_cat == "web_exploitation" and "web_ctf_deep_surface_audit" not in seen_strats:
                _add("Secondary Web/JWT/API surface audit", "web_ctf_deep_surface_audit", "CTF-01", 80, "Secondary category classification indicates web/API/JWT structures.", round_num=2)
            elif sec_cat == "digital_forensics":
                _add("Secondary Deep Forensics inspection", "forensics_deep_artifact_audit", "CTF-03", 80, "Secondary category indicates embedded archive, EOF trailer, or document artifact.", round_num=2)
            elif sec_cat == "steganography":
                _add("Secondary Advanced Stego extraction", "stego_advanced_extract", "CTF-08", 79, "Secondary category indicates image/audio/whitespace steganography.", round_num=2)
            elif sec_cat == "reverse_engineering":
                _add("Secondary Static RE script/bytecode audit", "re_script_bytecode_audit", "CTF-04", 78, "Secondary category indicates obfuscated script or binary structures.", round_num=2)

        # Cap to profile/budget max_hypotheses
        cap = int(spec.budget.max_hypotheses)
        if profile == "quick":
            cap = min(cap, 6)
        hyps = hyps[: max(1, cap)]
        return {
            "category": cat,
            "primary_specialist_id": primary_spec,
            "prior_lessons_retrieved": prior_lessons,
            "hypotheses": hyps,
            "weakness_domains": weakness_domains,
            "estimated_difficulty": classification.get("estimated_difficulty", "Intermediate"),
            "stages_expected": classification.get("stages_expected", 1),
        }

    def revise_after_failure(
        self,
        spec: CTFChallengeSpec,
        failed_strategies: set[str],
        discovered_clues: list[str],
        round_num: int,
    ) -> list[dict[str, Any]]:
        """Generate non-duplicate follow-up hypotheses when earlier strategies failed."""
        fallback_catalog = [
            ("Fallback: Cross-correlate companion/intermediate artifacts", "multifile_cross_correlate", "CTF-02", 85),
            ("Fallback: Pro Multi-Layer Crypto, XOR Crib & Weak RSA Suite", "crypto_classical_modern_suite", "CTF-02", 82),
            ("Fallback: Deep Web CTF Surface, JWT, GraphQL & Source-Map Audit", "web_ctf_deep_surface_audit", "CTF-01", 81),
            ("Fallback: Pro Stego (Zero-Width, Whitespace, PNG Chunks, Multi-LSB, WAV)", "stego_advanced_extract", "CTF-08", 80),
            ("Fallback: Pro Deep Forensics (Archives, PDF, SQLite, Git, PCAP)", "forensics_deep_artifact_audit", "CTF-03", 78),
            ("Fallback: Pro RE Script & Bytecode Deobfuscation", "re_script_bytecode_audit", "CTF-04", 76),
            ("Fallback: Pro OSINT Metadata & Indicator Extraction", "osint_metadata_intel", "CTF-09", 74),
            ("Fallback: Caesar/ROT13 sweep over extracted clues", "crypto_caesar_rot_sweep", "CTF-02", 72),
            ("Fallback: Single-byte XOR sweep over binary/text artifacts", "crypto_xor_and_rsa_analysis", "CTF-02", 70),
        ]
        revised: list[dict[str, Any]] = []
        for title, strat, sid, prio in fallback_catalog:
            if strat in failed_strategies:
                continue
            if strat.startswith("web_") and not spec.target_url and not spec.artifact_paths:
                continue
            if strat in ("stego_advanced_extract", "forensics_deep_artifact_audit", "re_script_bytecode_audit", "osint_metadata_intel") and not spec.artifact_paths:
                continue
            revised.append({
                "challenge_id": spec.challenge_id,
                "category": spec.category_hint or "miscellaneous",
                "title": title,
                "strategy": strat,
                "specialist_id": sid,
                "priority": prio,
                "round_num": round_num,
                "status": "pending",
                "rationale": f"Strategy revision round {round_num} after prior strategies yielded no valid flag (clues={len(discovered_clues)}).",
                "selection_reason": f"Adaptive fallback round {round_num} avoiding already-attempted strategies.",
            })
            if len(revised) >= 3:
                break
        return revised
