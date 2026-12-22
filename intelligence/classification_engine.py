#!/usr/bin/env python3
"""
STRIX CTF Intelligence Architecture — Challenge Classification Engine
(`intelligence/classification_engine.py`).

Contains 120 distinct classification patterns (`PAT-001`..`PAT-120`) spanning
magic bytes, file extensions, archive headers, encodings, ciphertexts, HTTP/API
schemas, source-code markers, PCAP protocols, cloud/IaC configs, AI/LLM clues,
and multi-stage patterns.
"""
from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from strix_paths import _is_forbidden_enterprise_path

from .methodology_engine import get_playbook, select_methodologies
from .skills_catalog import recommend_skills_for_clues

SPEC_TO_CTF_CATEGORY: dict[str, str] = {
    "web_security": "web_exploitation",
    "api_security": "web_exploitation",
    "cryptography": "cryptography",
    "reverse_engineering": "reverse_engineering",
    "binary_analysis": "binary_exploitation",
    "digital_forensics": "digital_forensics",
    "steganography": "steganography",
    "network_forensics": "network_analysis",
    "osint": "osint",
    "ai_security": "miscellaneous",
    "cloud_security": "linux_system",
    "container_security": "linux_system",
    "programming": "programming_algorithmic",
    "mathematics": "cryptography",
    "miscellaneous": "miscellaneous",
}

# Tuple schema:
# (name, kind, category, weight, difficulty_hint, regex_or_magic, extensions, tools)
# kind: magic | extension | encoding | ciphertext | http_api | code_ast | protocol | cloud_iac | clue
_RAW_PATTERNS: list[tuple[str, str, str, float, str, str, tuple[str, ...], tuple[str, ...]]] = [
    # --- Magic bytes (30) ---
    ("PNG Image Magic", "magic", "steganography", 0.72, "Beginner", "89504e470d0a1a0a", (".png",), ("pngcheck", "zsteg", "exiftool", "binwalk")),
    ("JPEG Image Magic", "magic", "steganography", 0.70, "Beginner", "ffd8ff", (".jpg", ".jpeg"), ("exiftool", "steghide", "binwalk")),
    ("GIF87a/89a Magic", "magic", "steganography", 0.68, "Intermediate", "47494638", (".gif",), ("exiftool", "magick", "python3")),
    ("BMP Bitmap Magic", "magic", "steganography", 0.66, "Intermediate", "424d", (".bmp",), ("xxd", "stegsolve", "python3")),
    ("TIFF Little-Endian Magic", "magic", "steganography", 0.60, "Intermediate", "49492a00", (".tif", ".tiff"), ("exiftool", "magick")),
    ("TIFF Big-Endian Magic", "magic", "steganography", 0.60, "Intermediate", "4d4d002a", (".tif", ".tiff"), ("exiftool", "magick")),
    ("RIFF/WAV/WebP Container Magic", "magic", "steganography", 0.66, "Beginner", "52494646", (".wav", ".webp", ".avi"), ("file", "exiftool", "audacity", "ffmpeg")),
    ("FLAC Lossless Audio Magic", "magic", "steganography", 0.68, "Intermediate", "664c6143", (".flac",), ("exiftool", "audacity", "ffmpeg")),
    ("ID3/MP3 Audio Magic", "magic", "steganography", 0.62, "Beginner", "494433", (".mp3",), ("exiftool", "audacity", "ffmpeg")),
    ("OGG Media Container Magic", "magic", "steganography", 0.62, "Intermediate", "4f676753", (".ogg",), ("exiftool", "ffmpeg", "audacity")),
    ("MIDI Audio Header Magic", "magic", "miscellaneous", 0.75, "Intermediate", "4d546864", (".mid", ".midi"), ("xxd", "python3")),
    ("PDF Document Magic", "magic", "digital_forensics", 0.72, "Intermediate", "25504446", (".pdf",), ("pdf-parser", "exiftool", "binwalk")),
    ("ZIP / OOXML / JAR / APK Magic", "magic", "digital_forensics", 0.60, "Beginner", "504b0304", (".zip", ".docx", ".xlsx", ".pptx", ".jar", ".apk"), ("file", "binwalk", "python3")),
    ("GZIP Archive Magic", "magic", "digital_forensics", 0.62, "Beginner", "1f8b08", (".gz", ".tgz"), ("file", "binwalk", "python3")),
    ("BZIP2 Archive Magic", "magic", "digital_forensics", 0.64, "Beginner", "425a68", (".bz2",), ("file", "binwalk", "python3")),
    ("XZ Archive Magic", "magic", "digital_forensics", 0.64, "Beginner", "fd377a585a00", (".xz",), ("file", "binwalk", "python3")),
    ("ZSTD Compressed Stream Magic", "magic", "miscellaneous", 0.66, "Intermediate", "28b52ffd", (".zst",), ("file", "binwalk", "python3")),
    ("7-Zip Archive Magic", "magic", "digital_forensics", 0.66, "Beginner", "377abcaf271c", (".7z",), ("file", "binwalk")),
    ("RAR Archive Magic", "magic", "digital_forensics", 0.66, "Beginner", "526172211a07", (".rar",), ("file", "binwalk")),
    ("SQLite3 Database Magic", "magic", "digital_forensics", 0.85, "Beginner", "53514c69746520666f726d6174", (".sqlite", ".sqlite3", ".db"), ("sqlite3", "strings", "python3")),
    ("ELF Binary Magic", "magic", "reverse_engineering", 0.86, "Intermediate", "7f454c46", (".elf", ".so", ".o", ".ko"), ("file", "readelf", "checksec", "ghidra", "objdump")),
    ("PE / MZ Executable Magic", "magic", "reverse_engineering", 0.82, "Intermediate", "4d5a", (".exe", ".dll", ".sys"), ("file", "radare2", "ghidra", "exiftool")),
    ("Mach-O 64-bit Magic", "magic", "reverse_engineering", 0.85, "Advanced", "cffaedfe", (".macho", ".dylib"), ("file", "rizin", "ghidra")),
    ("Java Class / Fat Mach-O Magic", "magic", "reverse_engineering", 0.78, "Beginner", "cafebabe", (".class",), ("file", "jadx", "xxd")),
    ("WebAssembly Binary Magic", "magic", "reverse_engineering", 0.88, "Intermediate", "0061736d", (".wasm",), ("file", "strings", "python3")),
    ("Android DEX Magic", "magic", "reverse_engineering", 0.88, "Intermediate", "6465780a", (".dex",), ("jadx", "apktool", "strings")),
    ("OLE2 Compound Document Magic", "magic", "digital_forensics", 0.82, "Intermediate", "d0cf11e0a1b11ae1", (".doc", ".xls", ".ppt", ".msg"), ("oletools", "file", "strings")),
    ("PCAP Classic Magic LE", "magic", "network_forensics", 0.90, "Beginner", "d4c3b2a1", (".pcap", ".cap"), ("tshark", "wireshark", "scapy")),
    ("PCAPNG Next-Gen Magic", "magic", "network_forensics", 0.92, "Beginner", "0a0d0d0a", (".pcapng",), ("tshark", "wireshark", "strings")),
    ("QCOW2 / Apple bplist / EVTX Magic", "magic", "digital_forensics", 0.80, "Intermediate", "514649fb", (".qcow2", ".plist", ".evtx"), ("file", "mmls", "python3")),
    # --- File extensions (20) ---
    ("Disk Image Extension", "extension", "digital_forensics", 0.78, "Intermediate", r"\.(?:dd|img|e01|raw|vmdk|vhd|ova)\b", (".dd", ".img", ".e01", ".raw", ".vmdk", ".vhd", ".ova"), ("sleuthkit", "mmls", "fls", "autopsy", "foremost")),
    ("Memory Dump Extension", "extension", "digital_forensics", 0.86, "Intermediate", r"\.(?:mem|dmp|vmem|lime|hiberfil)\b", (".mem", ".dmp", ".vmem", ".lime"), ("volatility3", "yara", "strings")),
    ("Windows Event Log Extension", "extension", "digital_forensics", 0.82, "Intermediate", r"\.evtx\b", (".evtx",), ("python3", "jq", "ripgrep")),
    ("Windows Forensics Artifact Ext", "extension", "digital_forensics", 0.78, "Intermediate", r"\.(?:pf|lnk|dat|hive)\b", (".pf", ".lnk", ".dat"), ("python3", "exiftool", "strings")),
    ("Android Package Extension", "extension", "reverse_engineering", 0.86, "Intermediate", r"\.apk\b", (".apk",), ("apktool", "jadx", "readelf")),
    ("Python Bytecode Extension", "extension", "reverse_engineering", 0.82, "Beginner", r"\.pyc\b", (".pyc",), ("python3", "file", "xxd")),
    ("Firmware Image Extension", "extension", "reverse_engineering", 0.78, "Intermediate", r"\.(?:bin|fw|rom|squashfs|jffs2)\b", (".bin", ".fw", ".rom", ".squashfs", ".jffs2"), ("binwalk", "file", "strings")),
    ("Email Forensics Extension", "extension", "digital_forensics", 0.76, "Beginner", r"\.(?:eml|mbox|msg)\b", (".eml", ".mbox", ".msg"), ("python3", "ripgrep", "exiftool")),
    ("Font File Extension", "extension", "steganography", 0.68, "Advanced", r"\.(?:ttf|otf|woff2?)\b", (".ttf", ".otf", ".woff", ".woff2"), ("file", "xxd", "python3")),
    ("SVG Vector Extension", "extension", "steganography", 0.62, "Intermediate", r"\.svg\b", (".svg",), ("ripgrep", "exiftool", "file")),
    ("Video Container Extension", "extension", "steganography", 0.70, "Intermediate", r"\.(?:mp4|mkv|mov|avi|webm)\b", (".mp4", ".mkv", ".mov", ".avi", ".webm"), ("ffmpeg", "exiftool", "binwalk")),
    ("HAR Capture Extension", "extension", "api_security", 0.82, "Beginner", r"\.har\b", (".har",), ("jq", "har", "python3")),
    ("Certificate / Key Extension", "extension", "cryptography", 0.78, "Beginner", r"\.(?:pem|der|crt|cer|csr|key|pub|p12)\b", (".pem", ".der", ".crt", ".cer", ".csr", ".key", ".pub"), ("openssl", "python3")),
    ("ML Model Pickle/Weight Ext", "extension", "ai_security", 0.84, "Intermediate", r"\.(?:pkl|pickle|pt|pth|ckpt|joblib|safetensors|gguf|onnx)\b", (".pkl", ".pickle", ".pt", ".pth", ".ckpt", ".joblib", ".safetensors", ".gguf", ".onnx"), ("file", "python3", "xxd")),
    ("IaC Terraform/CFN Extension", "extension", "cloud_security", 0.82, "Beginner", r"\.(?:tf|tfvars|tfstate|bicep)\b", (".tf", ".tfvars", ".tfstate", ".bicep"), ("jq", "ripgrep", "python3")),
    ("Container Manifest Extension", "extension", "container_security", 0.80, "Beginner", r"(?:dockerfile|docker-compose\.ya?ml|\.dockerignore)\b", (".dockerfile",), ("ripgrep", "jq")),
    ("Logic Analyzer / RF Extension", "extension", "miscellaneous", 0.82, "Intermediate", r"\.(?:vcd|iq|cfile|sr|sal)\b", (".vcd", ".iq", ".cfile", ".sr"), ("python3", "ffmpeg")),
    ("Protobuf / GraphQL Schema Ext", "extension", "api_security", 0.80, "Intermediate", r"\.(?:proto|graphql|gql)\b", (".proto", ".graphql", ".gql"), ("ripgrep", "jq", "python3")),
    ("Git Bundle / Patch Extension", "extension", "digital_forensics", 0.74, "Intermediate", r"\.(?:bundle|patch|diff)\b", (".bundle", ".patch", ".diff"), ("file", "ripgrep", "python3")),
    ("Spreadsheet Data Extension", "extension", "miscellaneous", 0.62, "Beginner", r"\.(?:xlsx|xls|ods|csv)\b", (".xlsx", ".xls", ".ods", ".csv"), ("exiftool", "python3", "ripgrep")),
    # --- Encodings & Ciphertexts (18) ---
    ("Base64 Blob Pattern", "encoding", "cryptography", 0.56, "Beginner", r"\b(?:[A-Za-z0-9+/]{4}){6,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?\b", (), ("cyberchef", "python3")),
    ("Base32 Blob Pattern", "encoding", "cryptography", 0.62, "Beginner", r"\b(?:[A-Z2-7]{8}){3,}(?:[A-Z2-7]{2,6}={1,6})?\b", (), ("cyberchef", "python3")),
    ("Hex Ciphertext Sequence", "encoding", "cryptography", 0.58, "Beginner", r"\b(?:[0-9a-fA-F]{2}\s+){8,}[0-9a-fA-F]{2}\b|\b[0-9a-fA-F]{32,}\b", (), ("cyberchef", "python3", "xxd")),
    ("Binary Bitstring Pattern", "encoding", "cryptography", 0.64, "Beginner", r"\b(?:[01]{8}\s+){4,}[01]{8}\b", (), ("cyberchef", "python3")),
    ("Morse Code Pattern", "encoding", "miscellaneous", 0.74, "Beginner", r"(?:[.\-]{1,5}\s+){5,}[.\-]{1,5}", (), ("cyberchef", "python3")),
    ("Unicode Zero-Width Marker", "encoding", "steganography", 0.88, "Beginner", r"[\u200b\u200c\u200d\u2060\ufeff]", (), ("python3", "xxd")),
    ("Unicode Tag-Plane Marker", "encoding", "steganography", 0.92, "Advanced", r"[\U000e0000-\U000e007f]", (), ("python3", "xxd")),
    ("JWT Token Pattern", "encoding", "api_security", 0.90, "Beginner", r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*", (), ("python3", "jq", "cyberchef")),
    ("PEM Key / Certificate Header", "encoding", "cryptography", 0.86, "Beginner", r"-----BEGIN [A-Z0-9 ]+-----", (), ("openssl", "python3")),
    ("Modular Crypt Hash Prefix", "ciphertext", "cryptography", 0.80, "Beginner", r"\$(?:2[aby]|5|6|argon2(?:id|i|d))\$", (), ("hashid", "python3")),
    ("RSA Parameter Tuple Clue", "ciphertext", "cryptography", 0.88, "Intermediate", r"\brsa\b|\b(?:modulus|wiener|hastad|fermat|coppersmith|oaep)\b|\bn\s*=\s*\d{20,}", (), ("python3", "sympy", "sagemath", "rsactftool")),
    ("Elliptic Curve / ECDSA Clue", "ciphertext", "cryptography", 0.86, "Advanced", r"\b(?:ecdsa|secp256|ed25519|elliptic curve|weierstrass|anomalous|nonce reuse)\b", (), ("sagemath", "python3", "cryptography")),
    ("AES / ECB / CBC / GCM Clue", "ciphertext", "cryptography", 0.82, "Intermediate", r"\b(?:aes|ecb|cbc|ctr|gcm|pkcs7|padding oracle|iv)\b", (), ("python3", "openssl", "cryptography", "cyberchef")),
    ("XOR / Repeating Key Clue", "ciphertext", "cryptography", 0.78, "Beginner", r"\b(?:xor|two-time pad|one-time pad|otp|keystream|crib)\b", (), ("python3", "cyberchef")),
    ("Classical Cipher Clue", "ciphertext", "cryptography", 0.78, "Beginner", r"\b(?:caesar|rot13|vigenere|affine|hill cipher|playfair|rail fence|transposition|substitution)\b", (), ("python3", "cyberchef")),
    ("PRNG / LFSR Clue", "ciphertext", "cryptography", 0.82, "Intermediate", r"\b(?:lcg|mt19937|lfsr|berlekamp|mersenne|prng|predictable seed)\b", (), ("python3", "z3", "sagemath")),
    ("Discrete Log / DH Clue", "ciphertext", "mathematics", 0.84, "Advanced", r"\b(?:diffie-hellman|discrete log|dlog|pohlig-hellman|bsgs|safe prime|primitive root)\b", (), ("sagemath", "sympy", "python3")),
    ("Lattice / LLL / Knapsack Clue", "ciphertext", "mathematics", 0.90, "Expert", r"\b(?:lll|bkz|lattice|knapsack|hidden number|hnp|cvp|svp|groebner)\b", (), ("sagemath", "python3")),
    # --- HTTP / API / Web Schemas (16) ---
    ("OpenAPI / Swagger Schema", "http_api", "api_security", 0.84, "Beginner", r"\b(?:openapi|swagger|api/docs|swagger\.json)\b", (), ("curl", "jq", "openapi", "httpie")),
    ("GraphQL Endpoint / Query", "http_api", "api_security", 0.88, "Intermediate", r"\b(?:graphql|__schema|__typename|mutation|introspection|apollo)\b", (), ("curl", "jq", "mitmproxy", "python3")),
    ("WebSocket Upgrade / Frame", "http_api", "api_security", 0.84, "Intermediate", r"\b(?:wss?://|websocket|sec-websocket|eventsource|text/event-stream)\b", (), ("playwright", "mitmproxy", "tshark")),
    ("OAuth2 / OIDC / PKCE Flow", "http_api", "api_security", 0.86, "Intermediate", r"\b(?:oauth2?|oidc|redirect_uri|pkce|code_challenge|id_token|jwks)\b", (), ("mitmproxy", "playwright", "curl", "jq")),
    ("SAML SSO Assertion", "http_api", "api_security", 0.86, "Expert", r"\b(?:saml|samlresponse|assertion|acs|xml signature|xsw)\b", (), ("python3", "cyberchef", "ripgrep")),
    ("SQL Injection Concept Clue", "http_api", "web_security", 0.82, "Beginner", r"\b(?:sqli|sql injection|sqlite|union select|order by|prepared statement)\b", (), ("curl", "mitmproxy", "python3")),
    ("XSS / DOM / CSP Clue", "http_api", "web_security", 0.80, "Beginner", r"\b(?:xss|innerhtml|postmessage|content-security-policy|csp|dom sink)\b", (), ("playwright", "mitmproxy", "curl", "ripgrep")),
    ("SSTI / Template Injection Clue", "http_api", "web_security", 0.84, "Intermediate", r"\b(?:ssti|jinja2|twig|freemarker|template injection|render_template_string)\b", (), ("curl", "mitmproxy", "python3")),
    ("SSRF / Internal Metadata Clue", "http_api", "web_security", 0.84, "Advanced", r"\b(?:ssrf|169\.254\.169\.254|webhook|url fetcher|metadata service|imds)\b", (), ("curl", "mitmproxy", "python3")),
    ("XXE / XML Parser Clue", "http_api", "web_security", 0.82, "Intermediate", r"\b(?:xxe|dtd|xml entity|soap|wsdl|xlink|xinclude)\b", (), ("curl", "python3", "ripgrep")),
    ("CSRF / CORS / Clickjacking Clue", "http_api", "web_security", 0.78, "Beginner", r"\b(?:csrf|cors|access-control-allow-origin|samesite|clickjacking|frame-ancestors)\b", (), ("curl", "mitmproxy", "playwright")),
    ("IDOR / BOLA / BFLA / Tenant Clue", "http_api", "api_security", 0.82, "Intermediate", r"\b(?:idor|bola|bfla|mass assignment|x-tenant-id|broken access|ownership)\b", (), ("curl", "mitmproxy", "httpie")),
    ("Web Cache / Smuggling Clue", "http_api", "web_security", 0.86, "Expert", r"\b(?:cache poisoning|cache deception|x-cache|request smuggling|desync|cl-te|h2c)\b", (), ("curl", "httpie", "tshark", "mitmproxy")),
    ("Race Condition / TOCTOU Clue", "http_api", "web_security", 0.82, "Advanced", r"\b(?:race condition|toctou|coupon|concurrent|double spend|idempotency)\b", (), ("python3", "curl", "httpie")),
    ("Path Traversal / Upload Clue", "http_api", "web_security", 0.78, "Beginner", r"\b(?:path traversal|lfi|zip slip|file upload|multipart|dot-dot-slash)\b", (), ("curl", "file", "exiftool", "mitmproxy")),
    ("gRPC / HTTP/2 Clue", "http_api", "api_security", 0.84, "Advanced", r"\b(?:grpc|protobuf|http/2|hpack|server reflection)\b", (), ("tshark", "ripgrep", "python3")),
    # --- Source Code AST / Framework Markers (10) ---
    ("Flask / Django / FastAPI Source", "code_ast", "web_security", 0.70, "Beginner", r"\b(?:from flask|django\.urls|fastapi|@app\.route)\b", (), ("ripgrep", "curl", "python3")),
    ("Express / Node Prototype Merge", "code_ast", "web_security", 0.76, "Advanced", r"\b(?:__proto__|prototype pollution|express\(\)|lodash\.merge|child_process)\b", (), ("ripgrep", "playwright", "python3")),
    ("Unsafe Deserialization Sink", "code_ast", "web_security", 0.84, "Advanced", r"\b(?:pickle\.loads?|yaml\.load\(|unserialize\(|objectinputstream|viewstate)\b", (), ("ripgrep", "python3", "xxd")),
    ("Native Memory-Safety Sink", "code_ast", "binary_analysis", 0.86, "Intermediate", r"\b(?:gets\(|strcpy\(|sprintf\(|printf\(buf|use-after-free|uaf|double free|heap|ptmalloc)\b", (), ("checksec", "readelf", "ghidra", "objdump", "gdb")),
    ("Binary Mitigations Clue", "code_ast", "binary_analysis", 0.88, "Beginner", r"\b(?:checksec|relro|canary|pie|aslr|nx|got/plt|rop|cyclic)\b", (), ("checksec", "readelf", "pwntools", "objdump")),
    ("Seccomp / Sandbox BPF Clue", "code_ast", "binary_analysis", 0.88, "Advanced", r"\b(?:seccomp|pr_set_seccomp|bpf|chroot|suid|sgid|ld_preload|capabilities)\b", (), ("readelf", "python3", "ghidra")),
    ("Custom VM / Obfuscation Clue", "code_ast", "reverse_engineering", 0.88, "Expert", r"\b(?:custom vm|bytecode|dispatcher|cff|ollvm|anti-debug|ptrace|packer|upx)\b", (), ("ghidra", "rizin", "radare2", "python3")),
    ("Z3 / Symbolic RE Clue", "code_ast", "reverse_engineering", 0.84, "Advanced", r"\b(?:z3|angr|claripy|symbolic execution|smt|bitvec)\b", (), ("z3", "angr", "python3")),
    ("PyJail / Restricted Shell Clue", "code_ast", "miscellaneous", 0.84, "Intermediate", r"\b(?:pyjail|rbash|restricted shell|ast filter|blacklist bypass|eval sandbox)\b", (), ("python3", "ripgrep")),
    ("Fuzzing / Sanitizer Clue", "code_ast", "binary_analysis", 0.82, "Intermediate", r"\b(?:afl\+\+|libfuzzer|asan|ubsan|msan|fuzzing|core dump|sigsegv)\b", (), ("gdb", "python3", "readelf")),
    # --- Protocol & Network Clues (10) ---
    ("DNS Tunneling / TXT Clue", "protocol", "network_forensics", 0.86, "Intermediate", r"\b(?:dns tunnel|txt record|nxdomain|subdomain entropy|dig)\b", (), ("tshark", "python3", "cyberchef")),
    ("ICMP Covert Exfil Clue", "protocol", "network_forensics", 0.82, "Intermediate", r"\b(?:icmp|ping exfil|echo request|ttl covert|timing channel)\b", (), ("tshark", "scapy", "python3")),
    ("TLS Keylog / Handshake Clue", "protocol", "network_forensics", 0.88, "Intermediate", r"\b(?:sslkeylog|keylog\.txt|client_random|sni|ja3|tls handshake)\b", (), ("tshark", "wireshark", "openssl")),
    ("USB HID / Keystroke Capture", "protocol", "network_forensics", 0.88, "Intermediate", r"\b(?:usbhid|usb\.capdata|keystroke|hid report|mouse stroke|btsnoop)\b", (), ("tshark", "python3", "magick")),
    ("802.11 Wi-Fi / EAPOL Clue", "protocol", "network_forensics", 0.84, "Intermediate", r"\b(?:802\.11|wpa2|wpa3|eapol|beacon|bssid|radiotap|aircrack)\b", (), ("tshark", "wireshark")),
    ("IoT / OT Wire Protocol Clue", "protocol", "network_forensics", 0.84, "Intermediate", r"\b(?:mqtt|coap|modbus|ics|scada|redis resp)\b", (), ("tshark", "wireshark")),
    ("Enterprise Auth PCAP Clue", "protocol", "network_forensics", 0.84, "Advanced", r"\b(?:kerberos|ntlm|ldap|smb2?|as-req|spn|zeek|suricata)\b", (), ("tshark", "wireshark", "jq")),
    ("VoIP SIP / RTP Clue", "protocol", "network_forensics", 0.82, "Intermediate", r"\b(?:sip|rtp|voip|sdp|ssrc|phone call)\b", (), ("tshark", "wireshark", "ffmpeg")),
    ("Legacy FTP / SMTP / SNMP Clue", "protocol", "network_forensics", 0.78, "Beginner", r"\b(?:ftp-data|pasv|smtp|imap|pop3|snmp|arp spoof|dhcp)\b", (), ("tshark", "wireshark")),
    ("SDR / UART / SPI / I2C / NFC Clue", "protocol", "miscellaneous", 0.86, "Intermediate", r"\b(?:sdr|uart|spi|i2c|logic analyzer|baud rate|rfid|nfc|mifare)\b", (), ("python3", "xxd", "ffmpeg")),
    # --- Cloud / Container / AI / OSINT / Multi-Stage Clues (16) ---
    ("AWS / GCP / Azure IAM Clue", "cloud_iac", "cloud_security", 0.86, "Intermediate", r"\b(?:aws|iam|sts|assumerole|s3 bucket|cloudtrail|kms|gcp|azure|entra|localstack)\b", (), ("jq", "ripgrep", "curl", "python3")),
    ("Terraform / IaC Config Clue", "cloud_iac", "cloud_security", 0.82, "Beginner", r"\b(?:terraform|cloudformation|tfstate|cdk|security group|vpc peering|iac)\b", (), ("jq", "ripgrep")),
    ("OIDC / CI-CD Cloud Trust Clue", "cloud_iac", "cloud_security", 0.82, "Advanced", r"\b(?:github actions|gitlab-ci|oidc|sub claim|externalid|confused deputy)\b", (), ("jq", "ripgrep")),
    ("Dockerfile / OCI Layer Clue", "cloud_iac", "container_security", 0.84, "Beginner", r"\b(?:dockerfile|docker\.sock|oci layer|whiteout|\.wh\.|distroless|buildkit|cosign|sbom)\b", (), ("jq", "ripgrep", "file", "python3")),
    ("Kubernetes / Helm / RBAC Clue", "cloud_iac", "container_security", 0.88, "Intermediate", r"\b(?:kubernetes|k8s|clusterrole|rbac|networkpolicy|kubelet|etcd|helm|kyverno|opa|pod security)\b", (), ("jq", "ripgrep", "python3")),
    ("Container Isolation / MicroVM Clue", "cloud_iac", "container_security", 0.84, "Advanced", r"\b(?:privileged container|hostpid|cap_sys_admin|gvisor|kata|firecracker|falco|rootless|podman)\b", (), ("jq", "ripgrep")),
    ("Prompt Injection / Guardrail Clue", "clue", "ai_security", 0.90, "Beginner", r"\b(?:prompt injection|system prompt|jailbreak|guardrail|indirect injection|owasp llm|chatbot)\b", (), ("curl", "python3", "cyberchef")),
    ("RAG / Agent / MCP Security Clue", "clue", "ai_security", 0.88, "Intermediate", r"\b(?:rag|vector db|embedding|function calling|tool call|mcp server|multi-agent|memory poisoning)\b", (), ("ripgrep", "jq", "python3")),
    ("AI Model Supply-Chain Clue", "clue", "ai_security", 0.84, "Intermediate", r"\b(?:safetensors|gguf|lora|huggingface|adversarial image|fgsm|data poisoning|membership inference)\b", (), ("file", "python3", "openssl")),
    ("OSINT Domain / CT / Archive Clue", "clue", "osint", 0.84, "Beginner", r"\b(?:osint|whois|rdap|crt\.sh|wayback|archive\.org|passive dns|dmarc|spf|dkim)\b", (), ("curl", "jq", "python3")),
    ("OSINT GeoINT / AIS / ADS-B Clue", "clue", "osint", 0.86, "Intermediate", r"\b(?:geolocation|geolocate|landmark|street view|exif gps|ais|mmsi|ads-b|icao|overpass)\b", (), ("exiftool", "magick", "python3")),
    ("OSINT Alias / Blockchain Clue", "clue", "osint", 0.82, "Intermediate", r"\b(?:username|handle|pgp keyserver|blockchain|txid|op_return|corporate registry)\b", (), ("curl", "jq", "python3")),
    ("Stego Tool / Technique Clue", "clue", "steganography", 0.88, "Beginner", r"\b(?:stego|steganography|lsb|zsteg|steghide|stegsolve|openstego|spectrogram|snow|acrostic|polyglot)\b", (), ("zsteg", "steghide", "stegsolve", "exiftool", "audacity")),
    ("Disk / Volatility / Git Forensics Clue", "clue", "digital_forensics", 0.86, "Intermediate", r"\b(?:volatility|malfind|pslist|sleuthkit|mmls|fls|ntfs|mft|timestomp|reflog|dangling commit|oletools)\b", (), ("volatility3", "sleuthkit", "fls", "mmls", "oletools", "yara")),
    ("Algorithm / DP / Graph / Esolang Clue", "clue", "programming", 0.82, "Intermediate", r"\b(?:algorithm|dynamic programming|dijkstra|segment tree|fenwick|brainfuck|befunge|esolang|quine|regex crossword|sudoku)\b", (), ("python3", "z3")),
    ("Multi-Stage / Correlation Clue", "clue", "miscellaneous", 0.72, "Advanced", r"\b(?:multi-stage|part 1|stage 2|correlate|matryoshka|nested archive|chain of)\b", (), ("python3", "jq", "file", "binwalk")),
]


def _build_patterns() -> list[dict[str, Any]]:
    patterns: list[dict[str, Any]] = []
    for i, (name, kind, cat, weight, diff_hint, pat, exts, tools) in enumerate(_RAW_PATTERNS, start=1):
        rec: dict[str, Any] = {
            "pattern_id": f"PAT-{i:03d}",
            "name": name,
            "kind": kind,
            "category": cat,
            "ctf_category": SPEC_TO_CTF_CATEGORY.get(cat, "miscellaneous"),
            "weight": float(weight),
            "difficulty_hint": diff_hint,
            "matcher": pat,
            "extensions": list(exts),
            "recommended_tools": list(tools),
        }
        if kind != "magic":
            rec["_compiled"] = re.compile(pat, re.IGNORECASE)
        patterns.append(rec)
    return patterns


CLASSIFICATION_PATTERNS: list[dict[str, Any]] = _build_patterns()
PATTERN_BY_ID: dict[str, dict[str, Any]] = {p["pattern_id"]: p for p in CLASSIFICATION_PATTERNS}

_DIFF_ORDER: dict[str, int] = {
    "Beginner": 1,
    "Intermediate": 2,
    "Advanced": 3,
    "Expert": 4,
    "Insane": 5,
    "Titan": 6,
}
_DIFF_EFFORT_MIN: dict[str, int] = {
    "Beginner": 15,
    "Intermediate": 35,
    "Advanced": 65,
    "Expert": 110,
    "Insane": 180,
    "Titan": 240,
}


def _extract_artifact_info(artifacts: list[Any] | None) -> tuple[list[str], list[str]]:
    names: list[str] = []
    magic_hexes: list[str] = []
    if not artifacts:
        return names, magic_hexes
    for art in artifacts:
        if isinstance(art, dict):
            nm = str(art.get("name") or art.get("filename") or art.get("path") or "")
            if nm:
                names.append(nm)
            mh = str(art.get("magic_hex") or art.get("header_hex") or "").lower().replace(" ", "")
            if mh:
                magic_hexes.append(mh)
            p_str = str(art.get("path") or "")
            if p_str and not mh and not _is_forbidden_enterprise_path(p_str):
                p = Path(p_str)
                if p.is_file():
                    try:
                        with p.open("rb") as fh:
                            magic_hexes.append(fh.read(32).hex())
                    except OSError:
                        pass
        elif isinstance(art, Path):
            names.append(art.name)
            p_str = str(art)
            if not _is_forbidden_enterprise_path(p_str) and art.is_file():
                try:
                    with art.open("rb") as fh:
                        magic_hexes.append(fh.read(32).hex())
                except OSError:
                    pass
        else:
            s = str(art or "")
            names.append(s)
            if s and not _is_forbidden_enterprise_path(s):
                p = Path(s)
                if p.is_file():
                    try:
                        with p.open("rb") as fh:
                            magic_hexes.append(fh.read(32).hex())
                    except OSError:
                        pass
    return names, magic_hexes


class ChallengeClassificationEngine:
    """Deterministic multi-signal CTF challenge classifier backed by 120 patterns."""

    def __init__(self, patterns: list[dict[str, Any]] | None = None) -> None:
        self.patterns = patterns if patterns is not None else CLASSIFICATION_PATTERNS

    def classify(
        self,
        title: str = "",
        description: str = "",
        artifacts: list[Any] | None = None,
        *,
        target_url: str = "",
    ) -> dict[str, Any]:
        art_names, magic_hexes = _extract_artifact_info(artifacts)
        text = " \n ".join(part for part in (title, description, target_url, " ".join(art_names)) if part)
        text_lower = text.lower()
        exts_present = {Path(n).suffix.lower() for n in art_names if Path(n).suffix}

        cat_scores: dict[str, float] = {}
        matched: list[dict[str, Any]] = []
        tool_counts: dict[str, int] = {}
        max_diff_rank = 1
        multi_stage_bonus = 0

        if target_url:
            cat_scores["web_security"] = cat_scores.get("web_security", 0.0) + 0.55

        for pat in self.patterns:
            hit = False
            if pat["kind"] == "magic":
                mhex = pat["matcher"]
                if any(h.startswith(mhex) for h in magic_hexes):
                    hit = True
            else:
                if pat["extensions"] and (exts_present & set(pat["extensions"])):
                    hit = True
                elif pat["_compiled"].search(text):
                    hit = True
            if hit:
                w = pat["weight"]
                cat = pat["category"]
                cat_scores[cat] = cat_scores.get(cat, 0.0) + w
                matched.append(
                    {
                        "pattern_id": pat["pattern_id"],
                        "name": pat["name"],
                        "kind": pat["kind"],
                        "category": cat,
                        "weight": w,
                    }
                )
                for t in pat["recommended_tools"]:
                    tool_counts[t] = tool_counts.get(t, 0) + 1
                dr = _DIFF_ORDER.get(pat["difficulty_hint"], 1)
                if dr > max_diff_rank:
                    max_diff_rank = dr
                if pat["name"] == "Multi-Stage / Correlation Clue":
                    multi_stage_bonus = 1

        # Explicit difficulty cues in prompt text
        if re.search(r"\b(?:titan|world[- ]class|grandmaster)\b", text_lower):
            max_diff_rank = max(max_diff_rank, 6)
        elif re.search(r"\b(?:insane|extreme)\b", text_lower):
            max_diff_rank = max(max_diff_rank, 5)
        elif re.search(r"\b(?:expert|hard)\b", text_lower):
            max_diff_rank = max(max_diff_rank, 4)
        elif re.search(r"\b(?:advanced|medium[- ]hard)\b", text_lower):
            max_diff_rank = max(max_diff_rank, 3)

        if not cat_scores:
            primary_cat = "miscellaneous"
            ranked_cats: list[tuple[str, float]] = [("miscellaneous", 0.2)]
            confidence = 0.25
        else:
            ranked_cats = sorted(cat_scores.items(), key=lambda x: (-x[1], x[0]))
            primary_cat = ranked_cats[0][0]
            top_score = ranked_cats[0][1]
            total_score = sum(s for _, s in ranked_cats)
            confidence = round(min(0.98, 0.35 + 0.45 * (top_score / max(total_score, 0.1)) + 0.04 * min(5, len(matched))), 3)

        secondary = [c for c, s in ranked_cats[1:4] if s >= 0.45]
        if len(secondary) >= 2 and multi_stage_bonus:
            max_diff_rank = min(6, max_diff_rank + 1)

        inv_diff = {v: k for k, v in _DIFF_ORDER.items()}
        est_difficulty = inv_diff.get(max_diff_rank, "Beginner")
        est_effort = _DIFF_EFFORT_MIN.get(est_difficulty, 25) + 15 * len(secondary)

        rec_tools = [t for t, _ in sorted(tool_counts.items(), key=lambda x: (-x[1], x[0]))[:10]]
        if not rec_tools:
            rec_tools = ["file", "strings", "xxd", "exiftool", "python3"]

        skills = recommend_skills_for_clues(text, category=primary_cat, limit=6)
        methods = select_methodologies(category=primary_cat, clues=text, limit=4)
        pb = get_playbook(f"{primary_cat} {text[:160]}")

        return {
            "primary_category": primary_cat,
            "primary_ctf_category": SPEC_TO_CTF_CATEGORY.get(primary_cat, "miscellaneous"),
            "secondary_categories": secondary,
            "confidence": confidence,
            "category_scores": {k: round(v, 3) for k, v in ranked_cats[:6]},
            "matched_pattern_ids": [m["pattern_id"] for m in matched],
            "matched_patterns": matched,
            "estimated_difficulty": est_difficulty,
            "estimated_effort_minutes": est_effort,
            "recommended_tool_ids": rec_tools,
            "recommended_skill_ids": [s["skill_id"] for s in skills],
            "recommended_methodology_ids": [m["methodology_id"] for m in methods],
            "recommended_playbook_id": pb["playbook_id"] if pb else "",
        }


def pattern_stats() -> dict[str, Any]:
    """Return classification pattern catalog metrics."""
    by_kind: dict[str, int] = {}
    by_cat: dict[str, int] = {}
    for p in CLASSIFICATION_PATTERNS:
        by_kind[p["kind"]] = by_kind.get(p["kind"], 0) + 1
        by_cat[p["category"]] = by_cat.get(p["category"], 0) + 1
    return {
        "total_patterns": len(CLASSIFICATION_PATTERNS),
        "unique_ids": len(PATTERN_BY_ID),
        "by_kind": by_kind,
        "by_category": by_cat,
    }
