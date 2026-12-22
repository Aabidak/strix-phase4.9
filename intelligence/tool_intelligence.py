#!/usr/bin/env python3
"""
STRIX CTF Intelligence Architecture — Tool Intelligence Catalog & Output Parsers
(`intelligence/tool_intelligence.py`).

Documents 315 real CTF analysis tools, Python libraries, GUIs, and specialized
utilities across 5 tool packs (`core`, `crypto-math`, `re-pwn`, `forensics-stego`,
`network-web` — 63 tools per pack), provides strictly sanitized host discovery using
`strix_paths.get_sanitized_host_path()` and `strix_paths.is_safe_host_executable()`,
and implements structured output-to-observation parsers for 13 baseline core tools
(`SUPPORTED_PARSERS`) plus extended parsers (`EXTENDED_PARSERS`).
"""
from __future__ import annotations

import importlib.util
import re
import shutil
import subprocess
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from strix_paths import get_sanitized_host_path, is_safe_host_executable

TOOL_PACKS: dict[str, dict[str, Any]] = {
    "core": {
        "pack_id": "core",
        "name": "Core Triage & Scripting Pack",
        "description": "Foundational format ID, text/binary inspection, JSON/regex filtering, metadata, and Python scripting.",
    },
    "crypto-math": {
        "pack_id": "crypto-math",
        "name": "Cryptography & Mathematics Pack",
        "description": "Symmetric/asymmetric crypto inspection, ASN.1/TLS, computer algebra, SMT solving, and number theory.",
    },
    "re-pwn": {
        "pack_id": "re-pwn",
        "name": "Reverse Engineering & Binary Analysis Pack",
        "description": "Static/dynamic native disassembly, ELF/PE/APK/bytecode analysis, mitigations, and sandboxed debugging.",
    },
    "forensics-stego": {
        "pack_id": "forensics-stego",
        "name": "Digital Forensics & Steganography Pack",
        "description": "Disk/memory/document/SQLite forensics, carving, media spectrograms, LSB planes, and metadata triage.",
    },
    "network-web": {
        "pack_id": "network-web",
        "name": "Network, Web, API & Cloud Pack",
        "description": "Packet capture triage, TLS/DNS/HTTP inspection, API/GraphQL/OpenAPI review, browser testing, and IaC/OSINT.",
    },
}

_SPEC_TO_CTF_CATS: dict[str, tuple[str, ...]] = {
    "web_security": ("web_exploitation",),
    "api_security": ("web_exploitation",),
    "cryptography": ("cryptography",),
    "reverse_engineering": ("reverse_engineering",),
    "binary_analysis": ("binary_exploitation", "reverse_engineering"),
    "digital_forensics": ("digital_forensics",),
    "steganography": ("steganography",),
    "network_forensics": ("network_analysis", "digital_forensics"),
    "osint": ("osint",),
    "ai_security": ("miscellaneous",),
    "cloud_security": ("linux_system",),
    "container_security": ("linux_system",),
    "programming": ("programming_algorithmic",),
    "mathematics": ("cryptography", "programming_algorithmic"),
    "miscellaneous": ("miscellaneous",),
}

# Compact tuple schema:
# (name, bin_or_mod, tool_type, license, inputs, outputs, deps, categories,
#  resource, exec_mode, pack, limitations, vargs, fast_probe)
_RAW_TOOLS: list[tuple[str, str, str, str, tuple[str, ...], tuple[str, ...], tuple[str, ...], tuple[str, ...], str, str, str, str, tuple[str, ...], bool]] = [
    # ==================== PACK: core (32) ====================
    ("python3", "python3", "cli", "PSF-2.0", ("script", "bytes", "text", "json"), ("stdout", "json", "bytes"), (), ("programming", "cryptography", "digital_forensics", "steganography", "reverse_engineering", "web_security", "miscellaneous"), "low", "safe_static", "core", "Never run untrusted scripts outside isolated sandbox.", ("--version",), True),
    ("file", "file", "cli", "BSD-2-Clause", ("any_file",), ("text", "mime"), ("libmagic",), ("digital_forensics", "reverse_engineering", "binary_analysis", "steganography", "miscellaneous"), "low", "safe_static", "core", "Inspects offset-0 magic; misses EOF-anchored polyglots.", ("--version",), True),
    ("strings", "strings", "cli", "GPL-3.0", ("binary", "dump", "image"), ("text",), ("binutils",), ("digital_forensics", "reverse_engineering", "binary_analysis", "steganography", "miscellaneous"), "low", "safe_static", "core", "Default ASCII skips UTF-16LE and stack-built strings.", ("--version",), True),
    ("xxd", "xxd", "cli", "Vim", ("binary", "hex"), ("hexdump", "binary"), (), ("digital_forensics", "reverse_engineering", "steganography", "miscellaneous"), "low", "safe_static", "core", "Large files need `-s`/`-l` offset slicing.", ("-v",), True),
    ("hexdump", "hexdump", "cli", "BSD-3-Clause", ("binary",), ("hexdump",), ("util-linux",), ("digital_forensics", "reverse_engineering", "miscellaneous"), "low", "safe_static", "core", "Default 16-bit endian output confuses byte order without `-C`.", ("--version",), True),
    ("od", "od", "cli", "GPL-3.0", ("binary",), ("octal", "hex", "text"), ("coreutils",), ("digital_forensics", "miscellaneous"), "low", "safe_static", "core", "Format specifier endianness requires care.", ("--version",), True),
    ("jq", "jq", "cli", "MIT", ("json", "jsonl"), ("json", "text"), ("oniguruma",), ("api_security", "cloud_security", "container_security", "osint", "miscellaneous"), "low", "safe_static", "core", "Very large single JSON arrays consume RAM without `--stream`.", ("--version",), True),
    ("ripgrep", "rg", "cli", "MIT/Unlicense", ("text", "source", "logs"), ("text", "json"), ("pcre2",), ("web_security", "api_security", "digital_forensics", "reverse_engineering", "miscellaneous"), "low", "safe_static", "core", "Skips hidden/gitignored files unless `-uu` passed.", ("--version",), True),
    ("grep", "grep", "cli", "GPL-3.0", ("text", "logs"), ("text",), (), ("digital_forensics", "web_security", "miscellaneous"), "low", "safe_static", "core", "PCRE backtracking regexes can stall on adversarial input.", ("--version",), True),
    ("awk", "awk", "cli", "GPL-3.0", ("text", "csv", "logs"), ("text",), (), ("digital_forensics", "network_forensics", "miscellaneous"), "low", "safe_static", "core", "Field splitting struggles with quoted CSV commas.", ("--version",), True),
    ("sed", "sed", "cli", "GPL-3.0", ("text", "stream"), ("text",), (), ("miscellaneous", "programming"), "low", "safe_static", "core", "In-place `-i` alters originals; always read copies.", ("--version",), True),
    ("cut", "cut", "cli", "GPL-3.0", ("text", "tsv"), ("text",), ("coreutils",), ("miscellaneous", "digital_forensics"), "low", "safe_static", "core", "Cannot reorder output columns or merge multi-char delimiters.", ("--version",), True),
    ("sort", "sort", "cli", "GPL-3.0", ("text",), ("text",), ("coreutils",), ("miscellaneous", "digital_forensics"), "low", "safe_static", "core", "Locale collation affects ASCII order unless `LC_ALL=C`.", ("--version",), True),
    ("uniq", "uniq", "cli", "GPL-3.0", ("sorted_text",), ("text",), ("coreutils",), ("miscellaneous", "digital_forensics"), "low", "safe_static", "core", "Requires pre-sorted input to deduplicate globally.", ("--version",), True),
    ("tr", "tr", "cli", "GPL-3.0", ("text", "bytes"), ("text", "bytes"), ("coreutils",), ("cryptography", "miscellaneous"), "low", "safe_static", "core", "Operates byte-wise; unsafe for multibyte UTF-8 transforms.", ("--version",), True),
    ("base64", "base64", "cli", "GPL-3.0", ("text", "bytes"), ("text", "bytes"), ("coreutils",), ("cryptography", "miscellaneous"), "low", "safe_static", "core", "Rejects URL-safe `-_` alphabet without translation.", ("--version",), True),
    ("base32", "base32", "cli", "GPL-3.0", ("text", "bytes"), ("text", "bytes"), ("coreutils",), ("cryptography", "miscellaneous"), "low", "safe_static", "core", "Expects uppercase RFC 4648 padding.", ("--version",), True),
    ("sha256sum", "sha256sum", "cli", "GPL-3.0", ("any_file",), ("hex_digest",), ("coreutils",), ("digital_forensics", "miscellaneous"), "low", "safe_static", "core", "Checksums confirm integrity only when manifest is trusted.", ("--version",), True),
    ("md5sum", "md5sum", "cli", "GPL-3.0", ("any_file",), ("hex_digest",), ("coreutils",), ("digital_forensics", "cryptography"), "low", "safe_static", "core", "Not collision-resistant; use SHA-256 for chain-of-custody.", ("--version",), True),
    ("diff", "diff", "cli", "GPL-3.0", ("text", "files"), ("unified_diff",), ("diffutils",), ("digital_forensics", "miscellaneous"), "low", "safe_static", "core", "Binary diffs need `cmp -l` or Python byte comparison.", ("--version",), True),
    ("cmp", "cmp", "cli", "GPL-3.0", ("binary",), ("byte_offsets",), ("diffutils",), ("digital_forensics", "steganography", "miscellaneous"), "low", "safe_static", "core", "Prints octal byte values under `-l`.", ("--version",), True),
    ("tar", "tar", "cli", "GPL-3.0", ("tar", "tgz", "txz"), ("files", "listing"), (), ("digital_forensics", "container_security", "miscellaneous"), "low", "safe_static", "core", "Always list entries (`-tvf`) before extracting to avoid symlink escapes.", ("--version",), True),
    ("unzip", "unzip", "cli", "Info-ZIP", ("zip", "jar", "apk", "docx"), ("files", "listing"), (), ("digital_forensics", "steganography", "miscellaneous"), "low", "safe_static", "core", "Inspect `-l` uncompressed sizes first to prevent zip bombs.", ("-v",), True),
    ("gzip", "gzip", "cli", "GPL-3.0", ("gz", "bytes"), ("bytes",), (), ("digital_forensics", "miscellaneous"), "low", "safe_static", "core", "Single-stream format without central directory.", ("--version",), True),
    ("bzip2", "bzip2", "cli", "BSD-style", ("bz2",), ("bytes",), (), ("digital_forensics", "miscellaneous"), "low", "safe_static", "core", "Slower compression/decompression than zstd.", ("--help",), True),
    ("xz", "xz", "cli", "0BSD/GPL", ("xz", "lzma"), ("bytes",), ("liblzma",), ("digital_forensics", "miscellaneous"), "medium", "safe_static", "core", "High-ratio LZMA2 can consume large memory on decode.", ("--version",), True),
    ("zstd", "zstd", "cli", "BSD-3-Clause", ("zst",), ("bytes",), (), ("digital_forensics", "miscellaneous"), "low", "safe_static", "core", "Requires `--long` cap awareness for large windows.", ("--version",), True),
    ("7z", "7z", "cli", "LGPL-2.1", ("7z", "zip", "rar", "iso"), ("files", "listing"), ("p7zip",), ("digital_forensics", "miscellaneous"), "medium", "safe_static", "core", "Check entry sizes and paths prior to extraction.", ("i",), True),
    ("yq", "yq", "cli", "MIT", ("yaml", "json", "toml", "xml"), ("yaml", "json"), (), ("cloud_security", "container_security", "api_security", "miscellaneous"), "low", "safe_static", "core", "Different distro builds (Go vs Python jq wrapper) differ in syntax.", ("--version",), True),
    ("sqlite3", "sqlite3", "cli", "Public Domain", ("sqlite", "db"), ("sql", "csv", "json"), (), ("digital_forensics", "miscellaneous", "web_security"), "low", "safe_static", "core", "Always pass `-readonly` URI so WAL companion files stay untouched.", ("--version",), True),
    ("cyberchef", "cyberchef", "webapp", "Apache-2.0", ("text", "bytes", "encodings"), ("text", "bytes"), ("browser",), ("cryptography", "steganography", "digital_forensics", "miscellaneous"), "low", "interactive_gui", "core", "Static offline HTML app; avoid pasting live secrets into public instances.", (), False),
    ("exiftool", "exiftool", "cli", "Artistic/GPL", ("image", "audio", "video", "pdf", "doc"), ("text", "json"), ("perl",), ("steganography", "digital_forensics", "osint", "miscellaneous"), "low", "safe_static", "core", "Use `-a -u -g1` to reveal duplicate/unknown tags; keep patched.", ("-ver",), True),
    # ==================== PACK: crypto-math (30) ====================
    ("openssl", "openssl", "cli", "Apache-2.0", ("pem", "der", "x509", "cipher", "pkcs"), ("text", "pem", "der"), (), ("cryptography", "network_forensics", "api_security"), "low", "safe_static", "crypto-math", "CLI syntax differs subtly between OpenSSL 1.1 and 3.x.", ("version",), True),
    ("sagemath", "sage", "cli", "GPL-3.0", ("math", "lattice", "ecc", "rsa"), ("text", "int"), ("python3", "gmp", "ntl", "flint"), ("cryptography", "mathematics"), "high", "safe_static", "crypto-math", "Heavy startup time and disk footprint; avoid unnecessary invocation.", ("--version",), False),
    ("sympy", "sympy", "python_lib", "BSD-3-Clause", ("python_expr", "int", "poly"), ("python_obj",), ("mpmath",), ("cryptography", "mathematics", "programming"), "low", "library_api", "crypto-math", "Symbolic factoring slows sharply past ~120-bit general composites.", (), False),
    ("pycryptodome", "Crypto", "python_lib", "BSD/PD", ("bytes", "keys"), ("bytes", "cipher_obj"), ("python3",), ("cryptography",), "low", "library_api", "crypto-math", "Careful with ECB/CBC API defaults; prefer GCM/EAX/ChaCha20.", (), False),
    ("cryptography_py", "cryptography", "python_lib", "Apache-2.0/BSD", ("bytes", "pem", "x509"), ("bytes", "keys"), ("openssl", "cffi"), ("cryptography", "api_security"), "low", "library_api", "crypto-math", "Intentionally restricts textbook unsafe raw RSA without helpers.", (), False),
    ("z3", "z3", "python_lib", "MIT", ("smt_constraints", "bitvec"), ("model", "sat/unsat"), ("libz3",), ("cryptography", "reverse_engineering", "programming", "mathematics"), "medium", "library_api", "crypto-math", "BitVec width/signedness bugs silently yield wrong models.", (), False),
    ("rsactftool", "RsaCtfTool", "cli", "MIT", ("pem", "n/e/c"), ("text", "key"), ("sympy", "pycryptodome", "gmpy2"), ("cryptography",), "medium", "safe_static", "crypto-math", "Automated timeout limits apply; manual math needed for custom variants.", ("--help",), False),
    ("gmpy2", "gmpy2", "python_lib", "LGPL-3.0", ("int",), ("int",), ("gmp", "mpfr", "mpc"), ("cryptography", "mathematics"), "low", "library_api", "crypto-math", "Requires system GMP C libraries to build.", (), False),
    ("numpy", "numpy", "python_lib", "BSD-3-Clause", ("array", "matrix"), ("array",), (), ("mathematics", "steganography", "ai_security", "programming"), "medium", "library_api", "crypto-math", "Float64 arrays lose exactness on modular/crypto integers >2^53.", (), False),
    ("scipy", "scipy", "python_lib", "BSD-3-Clause", ("signal", "wav", "matrix"), ("array", "fft"), ("numpy",), ("steganography", "mathematics", "miscellaneous"), "medium", "library_api", "crypto-math", "Large FFT windows consume substantial memory.", (), False),
    ("hashid", "hashid", "cli", "GPL-3.0", ("hash_str",), ("text", "json"), ("python3",), ("cryptography", "digital_forensics"), "low", "safe_static", "crypto-math", "Heuristic length matching gives ambiguous guesses (e.g., 32 hex).", ("--version",), True),
    ("hashcat", "hashcat", "cli", "MIT", ("hash_file", "wordlist"), ("plaintext",), ("opencl",), ("cryptography", "digital_forensics"), "high", "isolated_sandbox", "crypto-math", "Authorized lab recovery only; GPU/CPU intensive.", ("--version",), False),
    ("john", "john", "cli", "GPL-2.0", ("hash_file", "wordlist"), ("plaintext",), (), ("cryptography", "digital_forensics"), "high", "isolated_sandbox", "crypto-math", "Use strictly for authorized CTF hash/zip password recovery.", ("--list=build-info",), False),
    ("gpg", "gpg", "cli", "GPL-3.0", ("pgp", "asc", "sig"), ("text", "bytes"), ("gnupg",), ("cryptography", "osint", "digital_forensics"), "low", "safe_static", "crypto-math", "Point `--homedir` to temp dir so personal keyring stays untouched.", ("--version",), True),
    ("certutil", "certutil", "cli", "MPL-2.0", ("nss_db", "cert"), ("text",), ("libnss3-tools",), ("cryptography", "network_forensics"), "low", "safe_static", "crypto-math", "Syntax differs from Windows `certutil.exe`.", ("-H",), False),
    ("pyjwt", "jwt", "python_lib", "MIT", ("jwt_str", "key"), ("json", "jwt"), ("cryptography",), ("api_security", "cryptography"), "low", "library_api", "crypto-math", "Always pass explicit `algorithms=[...]` allowlist on decode.", (), False),
    ("pyasn1", "pyasn1", "python_lib", "BSD-2-Clause", ("der", "ber", "asn1"), ("python_obj",), (), ("cryptography",), "low", "library_api", "crypto-math", "BER vs strict DER canonicalization rules differ.", (), False),
    ("ecdsa_py", "ecdsa", "python_lib", "MIT", ("curve_params", "sig"), ("point", "bytes"), (), ("cryptography", "mathematics"), "low", "library_api", "crypto-math", "Educational/analysis library; not side-channel hardened for prod.", (), False),
    ("factordb_concept", "factordb", "webapp", "Community", ("int",), ("factors",), ("network",), ("cryptography", "mathematics"), "low", "passive_network", "crypto-math", "External lookup unavailable offline; use local sympy/sage first.", (), False),
    ("xortool", "xortool", "cli", "MIT", ("binary", "xor"), ("bytes", "stats"), ("python3",), ("cryptography",), "low", "safe_static", "crypto-math", "Sensitive to assumed most-frequent plaintext byte (`-c`).", ("--help",), False),
    ("fpylll", "fpylll", "python_lib", "GPL-2.0+", ("matrix",), ("reduced_matrix",), ("gmp", "mpfr"), ("cryptography", "mathematics"), "high", "library_api", "crypto-math", "Requires careful basis scaling and precision selection.", (), False),
    ("cypari2", "cypari2", "python_lib", "GPL-2.0+", ("int", "poly", "curve"), ("pari_obj",), ("libpari",), ("mathematics", "cryptography"), "medium", "library_api", "crypto-math", "PARI stack size limits large computations unless configured.", (), False),
    ("galois_py", "galois", "python_lib", "MIT", ("array", "gf_params"), ("poly", "array"), ("numpy", "numba"), ("mathematics", "cryptography"), "medium", "library_api", "crypto-math", "JIT compilation adds first-call latency.", (), False),
    ("mpmath", "mpmath", "python_lib", "BSD-3-Clause", ("float_expr",), ("mpf",), (), ("mathematics",), "low", "library_api", "crypto-math", "High precision still approximates roots unless verified in exact int.", (), False),
    ("pyparsing", "pyparsing", "python_lib", "MIT", ("text", "grammar"), ("ast",), (), ("programming", "cryptography"), "low", "library_api", "crypto-math", "Packrat mode needed to prevent backtracking slowdowns.", (), False),
    ("bitstring", "bitstring", "python_lib", "MIT", ("bytes", "bits"), ("bits", "int"), (), ("cryptography", "steganography", "programming"), "low", "library_api", "crypto-math", "Be explicit about LSB vs MSB bit ordering.", (), False),
    ("crcmod", "crcmod", "python_lib", "MIT", ("bytes", "poly"), ("int",), (), ("cryptography", "mathematics", "miscellaneous"), "low", "library_api", "crypto-math", "Verify initCrc, rev, and xorOut conventions.", (), False),
    ("argon2_cffi", "argon2", "python_lib", "MIT", ("password", "hash"), ("bool", "mcf"), ("cffi",), ("cryptography", "web_security"), "medium", "library_api", "crypto-math", "High memory cost intended to slow brute force.", (), False),
    ("asn1tools", "asn1tools", "python_lib", "MIT", ("asn_spec", "der"), ("dict", "bytes"), (), ("cryptography", "network_forensics"), "low", "library_api", "crypto-math", "Requires matching ASN.1 schema definition.", (), False),
    ("step_cli", "step", "cli", "Apache-2.0", ("jwt", "jwk", "x509", "ssh"), ("json", "pem"), (), ("api_security", "cryptography", "network_forensics"), "low", "safe_static", "crypto-math", "Ensure offline inspect flags (`jwt inspect`, `certificate inspect`).", ("version",), True),
    # ==================== PACK: re-pwn (36) ====================
    ("ghidra", "ghidra", "gui", "Apache-2.0", ("elf", "pe", "macho", "dex", "firmware"), ("decompiled_c", "asm", "cfg"), ("java17+",), ("reverse_engineering", "binary_analysis"), "high", "interactive_gui", "re-pwn", "High RAM usage; headless mode needs project scratch dir.", (), False),
    ("radare2", "radare2", "cli", "LGPL-3.0", ("elf", "pe", "macho", "raw"), ("asm", "json", "cfg"), (), ("reverse_engineering", "binary_analysis"), "medium", "safe_static", "re-pwn", "Always open read-only without `-w`; avoid running untrusted plugins.", ("-v",), True),
    ("rizin", "rizin", "cli", "LGPL-3.0", ("elf", "pe", "macho", "raw"), ("asm", "json", "cfg"), (), ("reverse_engineering", "binary_analysis"), "medium", "safe_static", "re-pwn", "Fork of radare2 with cleaned API; CLI flags differ slightly.", ("-v",), True),
    ("cutter", "cutter", "gui", "GPL-3.0", ("elf", "pe", "macho"), ("gui_cfg", "decompiled"), ("rizin", "qt"), ("reverse_engineering", "binary_analysis"), "medium", "interactive_gui", "re-pwn", "GUI front-end for Rizin; requires graphical display.", (), False),
    ("jadx", "jadx", "cli", "Apache-2.0", ("apk", "dex", "jar", "class"), ("java_src", "smali"), ("java",), ("reverse_engineering", "digital_forensics"), "high", "safe_static", "re-pwn", "Decompilation can obscure subtle try/catch or obfuscated control flow.", ("--version",), False),
    ("apktool", "apktool", "cli", "Apache-2.0", ("apk",), ("smali", "xml", "resources"), ("java",), ("reverse_engineering", "digital_forensics"), "medium", "safe_static", "re-pwn", "Decodes binary XML and smali; pair with `jadx` for Java view.", ("--version",), False),
    ("capstone", "capstone", "python_lib", "BSD-3-Clause", ("raw_bytes", "arch"), ("instructions",), (), ("reverse_engineering", "binary_analysis"), "low", "library_api", "re-pwn", "Disassembler only — no IR lifting or CFG recovery.", (), False),
    ("angr", "angr", "python_lib", "BSD-2-Clause", ("elf", "pe", "raw"), ("constraints", "state"), ("claripy", "z3", "pyvex"), ("reverse_engineering", "binary_analysis"), "high", "library_api", "re-pwn", "Prone to path explosion without tight find/avoid and length bounds.", (), False),
    ("binary_ninja_ce", "binaryninja", "gui", "Commercial-Free-Tier", ("elf", "pe", "macho"), ("hlil", "asm", "cfg"), (), ("reverse_engineering", "binary_analysis"), "medium", "interactive_gui", "re-pwn", "Free tier limits headless scripting and certain architectures.", (), False),
    ("gdb", "gdb", "cli", "GPL-3.0", ("elf", "core_dump"), ("registers", "backtrace", "asm"), (), ("binary_analysis", "reverse_engineering"), "medium", "isolated_sandbox", "re-pwn", "Dynamic execution of untrusted targets requires isolated container sandbox.", ("--version",), True),
    ("gef", "gef", "plugin", "MIT", ("gdb_session",), ("enhanced_tui",), ("gdb", "python3"), ("binary_analysis", "reverse_engineering"), "low", "isolated_sandbox", "re-pwn", "GDB enhancement plugin; run targets strictly in sandbox.", (), False),
    ("pwndbg", "pwndbg", "plugin", "MIT", ("gdb_session",), ("enhanced_tui",), ("gdb", "python3"), ("binary_analysis", "reverse_engineering"), "low", "isolated_sandbox", "re-pwn", "Do not load simultaneously with GEF inside the same GDB session.", (), False),
    ("pwntools", "pwn", "python_lib", "MIT/BSD/GPL", ("elf", "bytes", "tcp"), ("parsed_elf", "cyclic", "stream"), ("python3",), ("binary_analysis", "reverse_engineering", "programming"), "low", "library_api", "re-pwn", "Use read-only `ELF`/`checksec`/`cyclic` features; isolate network/exec calls.", (), False),
    ("checksec", "checksec", "cli", "BSD-3-Clause", ("elf", "pid"), ("text", "json"), ("readelf",), ("binary_analysis", "reverse_engineering"), "low", "safe_static", "re-pwn", "Cross-check Partial/Full RELRO and NX directly with `readelf -l/-d`.", ("--version",), True),
    ("readelf", "readelf", "cli", "GPL-3.0", ("elf",), ("text",), ("binutils",), ("reverse_engineering", "binary_analysis"), "low", "safe_static", "re-pwn", "ELF-only; cannot parse PE or Mach-O binaries.", ("--version",), True),
    ("objdump", "objdump", "cli", "GPL-3.0", ("elf", "pe", "object"), ("asm", "hex"), ("binutils",), ("reverse_engineering", "binary_analysis"), "low", "safe_static", "re-pwn", "Linear sweep can desynchronize on inline data inside `.text`.", ("--version",), True),
    ("nm", "nm", "cli", "GPL-3.0", ("elf", "archive", "so"), ("symbols",), ("binutils",), ("reverse_engineering", "binary_analysis"), "low", "safe_static", "re-pwn", "Stripped binaries require `-D` for dynamic symbols.", ("--version",), True),
    ("patchelf", "patchelf", "cli", "GPL-3.0", ("elf",), ("modified_elf",), (), ("binary_analysis", "reverse_engineering"), "low", "isolated_sandbox", "re-pwn", "Operates on copies only; altering interpreter mismatches symbols if careless.", ("--version",), True),
    ("lief", "lief", "python_lib", "Apache-2.0", ("elf", "pe", "macho", "dex"), ("parsed_binary",), (), ("reverse_engineering", "binary_analysis"), "low", "library_api", "re-pwn", "Preferred over regexes for programmatic ELF/PE/Mach-O inspection.", (), False),
    ("pyelftools", "elftools", "python_lib", "Public Domain", ("elf", "dwarf"), ("sections", "symbols", "dwarf"), (), ("reverse_engineering", "binary_analysis"), "low", "library_api", "re-pwn", "Read-only parser; ideal for pure-Python static ELF triage.", (), False),
    ("pefile", "pefile", "python_lib", "MIT", ("pe", "dll", "exe"), ("headers", "imports", "rsrc"), (), ("reverse_engineering", "binary_analysis"), "low", "library_api", "re-pwn", "Static PE parser; validate malformed RVAs cleanly.", (), False),
    ("unicorn", "unicorn", "python_lib", "GPL-2.0", ("raw_code", "arch"), ("cpu_state", "memory"), (), ("reverse_engineering", "binary_analysis"), "medium", "library_api", "re-pwn", "Emulates CPU instructions only; caller must stub OS syscalls.", (), False),
    ("keystone", "keystone", "python_lib", "GPL-2.0", ("asm_text", "arch"), ("machine_bytes",), (), ("reverse_engineering", "binary_analysis"), "low", "library_api", "re-pwn", "Assembler library useful for verifying ISA instruction encodings.", (), False),
    ("qiling", "qiling", "python_lib", "GPL-2.0", ("elf", "pe", "macho", "rootfs"), ("trace", "stdout"), ("unicorn", "capstone"), ("reverse_engineering", "binary_analysis"), "high", "isolated_sandbox", "re-pwn", "Needs matching target rootfs; disable host fs/net access strictly.", (), False),
    ("strace", "strace", "cli", "LGPL-2.1+", ("command", "pid"), ("syscall_trace",), (), ("binary_analysis", "reverse_engineering"), "low", "isolated_sandbox", "re-pwn", "Executes target — strictly sandboxed container only.", ("-V",), True),
    ("ltrace", "ltrace", "cli", "GPL-2.0", ("command", "pid"), ("libcall_trace",), (), ("binary_analysis", "reverse_engineering"), "low", "isolated_sandbox", "re-pwn", "Dynamic tracing; requires isolated sandbox.", ("-V",), True),
    ("ldd", "ldd", "cli", "LGPL-2.1+", ("elf",), ("lib_deps",), ("glibc",), ("binary_analysis", "reverse_engineering"), "low", "isolated_sandbox", "re-pwn", "Can invoke dynamic loader on untrusted ELF; prefer `readelf -d`!", ("--version",), True),
    ("c++filt", "c++filt", "cli", "GPL-3.0", ("mangled_symbol",), ("text",), ("binutils",), ("reverse_engineering", "binary_analysis"), "low", "safe_static", "re-pwn", "C++ Itanium ABI only; Rust v0/Swift need dedicated demanglers.", ("--version",), True),
    ("size", "size", "cli", "GPL-3.0", ("elf", "object"), ("section_sizes",), ("binutils",), ("binary_analysis", "reverse_engineering"), "low", "safe_static", "re-pwn", "Reports static section sizes, ignoring runtime heap/stack.", ("--version",), True),
    ("upx", "upx", "cli", "GPL-2.0+", ("packed_elf_pe",), ("unpacked_bin",), (), ("reverse_engineering",), "low", "safe_static", "re-pwn", "Only unpacks unmodified UPX stubs; always run `-d` on a copy.", ("--version",), True),
    ("javap", "javap", "cli", "GPL-2.0", ("class", "jar"), ("jvm_bytecode",), ("jdk",), ("reverse_engineering",), "low", "safe_static", "re-pwn", "Disassembly view; pair with `jadx` for higher-level readability.", ("-version",), True),
    ("wasm2wat", "wasm2wat", "cli", "Apache-2.0", ("wasm",), ("wat_text",), ("wabt",), ("reverse_engineering",), "low", "safe_static", "re-pwn", "Low-level text view; pair with JS glue loader review.", ("--version",), True),
    ("clang", "clang", "cli", "Apache-2.0", ("c", "cpp"), ("elf", "diagnostics"), (), ("binary_analysis", "programming"), "medium", "safe_static", "re-pwn", "Useful for compiling sanitizer harnesses on authorized source.", ("--version",), True),
    ("gcc", "gcc", "cli", "GPL-3.0", ("c", "cpp"), ("elf", "diagnostics"), (), ("binary_analysis", "programming"), "medium", "safe_static", "re-pwn", "Supports ASan/UBSan/hardening validation builds.", ("--version",), True),
    ("cppcheck", "cppcheck", "cli", "GPL-3.0", ("c", "cpp"), ("warnings", "xml"), (), ("binary_analysis",), "medium", "safe_static", "re-pwn", "Path-limited static checker; verify alerts manually.", ("--version",), True),
    ("semgrep", "semgrep", "cli", "LGPL-2.1", ("source_code", "yaml_rules"), ("json", "sarif", "text"), ("python3",), ("web_security", "api_security", "binary_analysis", "cloud_security", "container_security"), "medium", "safe_static", "re-pwn", "Rule-based AST matching; complement with manual dataflow review.", ("--version",), True),
    # ==================== PACK: forensics-stego (34) ====================
    ("volatility3", "vol", "cli", "VSL-1.0", ("memdump", "vmem", "lime"), ("text", "json", "dumped_files"), ("python3", "isf_symbols"), ("digital_forensics",), "high", "safe_static", "forensics-stego", "Requires matching OS ISF symbol tables for Linux/macOS dumps.", ("-h",), False),
    ("autopsy", "autopsy", "gui", "Apache-2.0", ("dd", "e01", "vmdk"), ("case_db", "timeline", "html"), ("sleuthkit", "java"), ("digital_forensics",), "high", "interactive_gui", "forensics-stego", "Heavy GUI workbench; use CLI `mmls`/`fls`/`icat` for quick triage.", (), False),
    ("sleuthkit", "tsk_recover", "cli", "CPL/IPL", ("dd", "img", "fs"), ("recovered_files", "text"), (), ("digital_forensics",), "medium", "safe_static", "forensics-stego", "Always pass partition byte offset (`-o <sector>`) for full disk images.", ("-V",), True),
    ("fls", "fls", "cli", "CPL/IPL", ("dd", "img", "fs"), ("file_listing", "bodyfile"), ("sleuthkit",), ("digital_forensics",), "low", "safe_static", "forensics-stego", "Use `-r -d` to list deleted entries recursively; pair with `icat`.", ("-V",), True),
    ("mmls", "mmls", "cli", "CPL/IPL", ("dd", "img", "disk"), ("partition_table",), ("sleuthkit",), ("digital_forensics",), "low", "safe_static", "forensics-stego", "Sector size defaults to 512 unless `-b` specified.", ("-V",), True),
    ("icat", "icat", "cli", "CPL/IPL", ("dd", "img", "inode"), ("bytes",), ("sleuthkit",), ("digital_forensics",), "low", "safe_static", "forensics-stego", "Redirect stdout strictly to a scratch file and hash immediately.", ("-V",), True),
    ("fsstat", "fsstat", "cli", "CPL/IPL", ("dd", "img", "fs"), ("text",), ("sleuthkit",), ("digital_forensics",), "low", "safe_static", "forensics-stego", "Confirms block/cluster sizes and volume labels before carving.", ("-V",), True),
    ("binwalk", "binwalk", "cli", "MIT", ("binary", "firmware", "image"), ("offsets", "extracted_files"), (), ("digital_forensics", "steganography", "reverse_engineering"), "medium", "safe_static", "forensics-stego", "Coincidental 2-byte zlib signatures trigger frequent false hits.", ("--help",), True),
    ("foremost", "foremost", "cli", "Public Domain", ("dd", "raw", "binary"), ("carved_files", "audit_txt"), (), ("digital_forensics", "steganography"), "medium", "safe_static", "forensics-stego", "Fails on fragmented files; deduplicate outputs via SHA-256.", ("-V",), True),
    ("scalpel", "scalpel", "cli", "GPL-2.0", ("dd", "raw"), ("carved_files",), (), ("digital_forensics",), "medium", "safe_static", "forensics-stego", "Requires explicit header/footer config edits to avoid zero matches.", ("-V",), False),
    ("bulk_extractor", "bulk_extractor", "cli", "MIT/PD", ("dd", "img", "mem"), ("feature_txt", "histograms"), (), ("digital_forensics", "network_forensics"), "high", "safe_static", "forensics-stego", "Generates noisy false hits on random high-entropy blobs.", ("-V",), False),
    ("yara", "yara", "cli", "BSD-3-Clause", ("rules_yar", "file", "dir"), ("matches_text",), (), ("digital_forensics", "reverse_engineering"), "low", "safe_static", "forensics-stego", "Broad rules slow scans and inflate false positives.", ("--version",), True),
    ("pdf-parser", "pdf-parser", "cli", "Public Domain", ("pdf",), ("objects", "streams", "text"), ("python3",), ("digital_forensics", "steganography"), "low", "safe_static", "forensics-stego", "Use `-f -d` carefully with disk-size caps on crafted PDF bombs.", ("--version",), False),
    ("pdfid", "pdfid", "cli", "Public Domain", ("pdf",), ("keyword_counts",), ("python3",), ("digital_forensics", "steganography"), "low", "safe_static", "forensics-stego", "Triage counter only; inspect objects with `pdf-parser`.", ("--version",), False),
    ("qpdf", "qpdf", "cli", "Apache-2.0", ("pdf",), ("normalized_pdf", "json"), (), ("digital_forensics", "steganography"), "low", "safe_static", "forensics-stego", "Inspect `--json` or `--qdf` cleanly on read-only copy.", ("--version",), True),
    ("oletools", "olevba", "cli", "BSD-like", ("doc", "xls", "ppt", "ole2"), ("macro_src", "risk_table"), ("python3",), ("digital_forensics",), "low", "safe_static", "forensics-stego", "Never execute macros; watch VBA p-code stomping.", ("--version",), False),
    ("zsteg", "zsteg", "cli", "MIT", ("png", "bmp"), ("lsb_candidates",), ("ruby",), ("steganography",), "low", "safe_static", "forensics-stego", "Lossless PNG/BMP only — useless on lossy JPEG.", ("--version",), True),
    ("stegsolve", "stegsolve", "gui", "Freeware", ("png", "bmp", "jpg", "gif"), ("bit_planes", "combined_img"), ("java",), ("steganography",), "low", "interactive_gui", "forensics-stego", "GUI Java jar; replicate visually via Pillow/NumPy when headless.", (), False),
    ("steghide", "steghide", "cli", "GPL-2.0", ("jpg", "bmp", "wav", "au"), ("embedded_file",), (), ("steganography",), "low", "safe_static", "forensics-stego", "Supports JPEG/BMP/WAV/AU only; requires passphrase for extraction.", ("--version",), True),
    ("openstego", "openstego", "gui", "GPL-2.0", ("png", "bmp"), ("extracted_file",), ("java",), ("steganography",), "low", "interactive_gui", "forensics-stego", "Specific RandomLSB/watermark format; GUI or CLI `-jar`.", (), False),
    ("pngcheck", "pngcheck", "cli", "zlib/MIT", ("png", "jng", "mng"), ("chunk_table", "crc_status"), (), ("steganography", "digital_forensics"), "low", "safe_static", "forensics-stego", "Flags CRC/IHDR mismatches; does not repair files automatically.", ("-h",), True),
    ("outguess", "outguess", "cli", "BSD-3-Clause", ("jpg", "pnm"), ("extracted_file",), (), ("steganography",), "low", "safe_static", "forensics-stego", "Classic JPEG DCT stego; requires matching key if encrypted.", ("-h",), False),
    ("stegseek", "stegseek", "cli", "GPL-2.0", ("jpg", "bmp", "wav"), ("extracted_file",), ("steghide_compat",), ("steganography",), "medium", "safe_static", "forensics-stego", "Fast authorized steghide recovery using hint wordlists.", ("--version",), False),
    ("audacity", "audacity", "gui", "GPL-3.0", ("wav", "mp3", "flac", "ogg"), ("spectrogram", "audio"), ("wxwidgets",), ("steganography", "osint"), "medium", "interactive_gui", "forensics-stego", "GUI audio editor; script headless checks via `ffmpeg`/`scipy`.", (), False),
    ("sonic_visualiser", "sonic-visualiser", "gui", "GPL-2.0", ("wav", "flac", "mp3"), ("spectrogram", "peaks"), ("qt",), ("steganography",), "medium", "interactive_gui", "forensics-stego", "GUI spectrogram analyzer; useful for ultrasonic visual text.", (), False),
    ("imagemagick", "magick", "cli", "ImageMagick", ("png", "jpg", "gif", "bmp", "tiff", "svg"), ("image", "metrics"), (), ("steganography", "osint", "miscellaneous"), "medium", "safe_static", "forensics-stego", "Restrict `policy.xml` before decoding untrusted SVGs/PDFs.", ("-version",), True),
    ("ffmpeg", "ffmpeg", "cli", "LGPL/GPL", ("mp4", "mkv", "wav", "mp3", "avi"), ("frames", "audio", "spectrogram"), (), ("steganography", "network_forensics", "miscellaneous"), "medium", "safe_static", "forensics-stego", "Use `-map` explicitly to inspect secondary streams/attachments.", ("-version",), True),
    ("ffprobe", "ffprobe", "cli", "LGPL/GPL", ("mp4", "mkv", "wav", "mp3"), ("json", "stream_info"), ("ffmpeg",), ("steganography", "digital_forensics"), "low", "safe_static", "forensics-stego", "Read-only metadata/stream inspector for all container media.", ("-version",), True),
    ("sox", "sox", "cli", "GPL/LGPL", ("wav", "flac", "ogg", "raw"), ("spectrogram_png", "audio"), (), ("steganography",), "low", "safe_static", "forensics-stego", "Great for headless spectrogram rendering (`-n spectrogram`).", ("--version",), True),
    ("PIL", "PIL", "python_lib", "HPND", ("png", "jpg", "bmp", "gif", "webp"), ("pixels", "image"), (), ("steganography", "miscellaneous"), "low", "library_api", "forensics-stego", "Decompression-bomb warnings trigger on huge untrusted dimensions.", (), False),
    ("zbarimg", "zbarimg", "cli", "LGPL-2.1", ("png", "jpg", "bmp"), ("qr_barcode_text",), ("zbar",), ("steganography", "miscellaneous"), "low", "safe_static", "forensics-stego", "Needs white quiet zone and upright contrast for reliable QR decode.", ("--version",), True),
    ("tesseract", "tesseract", "cli", "Apache-2.0", ("png", "jpg", "tiff"), ("ocr_text",), (), ("digital_forensics", "steganography", "miscellaneous"), "medium", "safe_static", "forensics-stego", "Confuses `O`/`0`, `l`/`1`, and `I` — verify critical strings visually.", ("--version",), True),
    ("git", "git", "cli", "GPL-2.0", ("git_repo", "bundle", "patch"), ("log", "diff", "objects"), (), ("digital_forensics", "osint", "miscellaneous"), "low", "safe_static", "forensics-stego", "Pass `-c safe.directory=*` carefully or inspect read-only copies without hooks!", ("--version",), True),
    ("testdisk", "testdisk", "cli", "GPL-2.0", ("dd", "img"), ("partition_recovery",), (), ("digital_forensics",), "low", "isolated_sandbox", "forensics-stego", "Interactive tool; run strictly on working copy never original evidence.", ("/version",), False),
    # ==================== PACK: network-web (36) ====================
    ("wireshark", "wireshark", "gui", "GPL-2.0", ("pcap", "pcapng", "btsnoop"), ("gui_dissection",), ("qt", "tshark"), ("network_forensics",), "high", "interactive_gui", "network-web", "GUI analyzer; keep updated as dissectors parse untrusted traffic.", (), False),
    ("tshark", "tshark", "cli", "GPL-2.0", ("pcap", "pcapng", "btsnoop"), ("text", "json", "pdml", "exported_objects"), ("wireshark-common",), ("network_forensics", "digital_forensics"), "medium", "safe_static", "network-web", "Display filters (`-Y`) differ from capture BPF filters (`-f`).", ("--version",), True),
    ("capinfos", "capinfos", "cli", "GPL-2.0", ("pcap", "pcapng"), ("text", "tab"), ("wireshark-common",), ("network_forensics",), "low", "safe_static", "network-web", "Summarizes capture headers, duration, linktype, and truncation.", ("--version",), True),
    ("editcap", "editcap", "cli", "GPL-2.0", ("pcap", "pcapng"), ("pcap_slice",), ("wireshark-common",), ("network_forensics",), "low", "safe_static", "network-web", "Converting pcapng->pcap discards comments and multi-interface blocks.", ("--version",), True),
    ("tcpdump", "tcpdump", "cli", "BSD-3-Clause", ("pcap", "iface"), ("pcap", "text"), ("libpcap",), ("network_forensics",), "low", "safe_static", "network-web", "Use `-r` offline; live capture requires elevated capability & scope.", ("--version",), True),
    ("scapy", "scapy", "python_lib", "GPL-2.0", ("pcap", "pcapng", "packets"), ("parsed_layers", "bytes"), ("python3",), ("network_forensics", "programming"), "medium", "library_api", "network-web", "`rdpcap` loads entire file into RAM; prefer `PcapReader` streaming.", (), False),
    ("mitmproxy", "mitmproxy", "cli", "MIT", ("http", "https", "ws", "flow"), ("flows", "har"), ("python3",), ("web_security", "api_security", "network_forensics"), "medium", "passive_network", "network-web", "Use dedicated temporary CA strictly inside authorized test browsers.", ("--version",), False),
    ("curl", "curl", "cli", "curl", ("url", "http"), ("headers", "body", "timing"), (), ("web_security", "api_security", "osint", "cloud_security"), "low", "passive_network", "network-web", "Pass `-i` without `-L` first so intermediate 3xx headers are preserved.", ("--version",), True),
    ("httpie", "http", "cli", "BSD-3-Clause", ("url", "json", "http"), ("colored_http", "json"), ("python3",), ("web_security", "api_security", "osint"), "low", "passive_network", "network-web", "Follows redirects only with `--follow`; avoid sending live secrets to wrong host.", ("--version",), True),
    ("playwright", "playwright", "python_lib", "Apache-2.0", ("url", "html", "dom"), ("dom", "screenshots", "har", "console"), ("chromium",), ("web_security", "api_security"), "high", "passive_network", "network-web", "Browser context must be isolated with no personal cookies/extensions.", (), False),
    ("requests", "requests", "python_lib", "Apache-2.0", ("url", "http"), ("response",), ("urllib3",), ("web_security", "api_security", "osint", "programming"), "low", "library_api", "network-web", "Always pass explicit `timeout=` and disable `allow_redirects` when inspecting hops.", (), False),
    ("httpx_py", "httpx", "python_lib", "BSD-3-Clause", ("url", "http2"), ("response",), (), ("web_security", "api_security"), "low", "library_api", "network-web", "Supports HTTP/2 and async; enforce explicit timeouts.", (), False),
    ("har", "har", "format_spec", "W3C-Draft", ("har_json",), ("requests", "responses", "timings"), ("jq", "python3"), ("api_security", "web_security", "network_forensics"), "low", "safe_static", "network-web", "HAR files routinely embed live cookies/Bearer tokens — redact before sharing!", (), False),
    ("openapi", "openapi", "format_spec", "Apache-2.0", ("openapi_json", "swagger_yaml"), ("route_inventory", "schemas"), ("jq", "yq"), ("api_security", "web_security"), "low", "safe_static", "network-web", "Published specs may omit deprecated or shadow endpoints.", (), False),
    ("dig", "dig", "cli", "MPL-2.0", ("domain",), ("dns_records",), ("bind9-dnsutils",), ("osint", "network_forensics", "cloud_security"), "low", "passive_network", "network-web", "Authoritative scope required; avoid intrusive AXFR unless authorized.", ("-v",), True),
    ("whois", "whois", "cli", "GPL-2.0", ("domain", "ip", "asn"), ("registration_text",), (), ("osint", "network_forensics"), "low", "passive_network", "network-web", "GDPR redaction hides personal registrants; pair with RDAP.", ("--version",), True),
    ("amass", "amass", "cli", "Apache-2.0", ("domain",), ("subdomains", "asn_graph"), (), ("osint",), "medium", "passive_network", "network-web", "Pass `-passive` to remain strictly non-intrusive.", ("-version",), False),
    ("subfinder", "subfinder", "cli", "MIT", ("domain",), ("subdomains",), (), ("osint",), "low", "passive_network", "network-web", "Aggregates passive OSINT APIs; deduplicate and verify scope.", ("-version",), False),
    ("zeek", "zeek", "cli", "BSD-3-Clause", ("pcap",), ("conn_log", "dns_log", "http_log", "ssl_log"), (), ("network_forensics",), "medium", "safe_static", "network-web", "Extracts concise metadata logs; inspect raw PCAP for byte-level payloads.", ("--version",), False),
    ("suricata", "suricata", "cli", "GPL-2.0", ("pcap", "rules"), ("eve_json", "alerts"), (), ("network_forensics",), "high", "safe_static", "network-web", "Offline `-r` replay produces `eve.json` alerts tied to flow IDs.", ("-V",), False),
    ("ngrep", "ngrep", "cli", "BSD-like", ("pcap", "regex"), ("matching_packets",), ("libpcap",), ("network_forensics",), "low", "safe_static", "network-web", "Searches per-packet, missing patterns split across TCP segments.", ("-V",), True),
    ("tcpflow", "tcpflow", "cli", "GPL-3.0", ("pcap",), ("stream_files",), ("libpcap",), ("network_forensics",), "medium", "safe_static", "network-web", "Writes one file per direction; inspect in clean scratch directory.", ("-V",), False),
    ("socat", "socat", "cli", "GPL-2.0", ("stream", "socket", "tls"), ("relay",), (), ("network_forensics", "programming"), "low", "passive_network", "network-web", "Avoid exposing listeners on `0.0.0.0` during lab debugging.", ("-V",), True),
    ("ncat", "ncat", "cli", "NPSL", ("tcp", "udp", "tls"), ("stream",), (), ("network_forensics", "miscellaneous"), "low", "passive_network", "network-web", "Verify remote host/scope and use timeouts (`-w`) cleanly.", ("--version",), True),
    ("trivy", "trivy", "cli", "Apache-2.0", ("image", "dockerfile", "terraform", "fs"), ("json", "sarif", "table"), (), ("container_security", "cloud_security", "api_security"), "medium", "safe_static", "network-web", "Offline mode `--skip-db-update` needs pre-fetched vulnerability DB.", ("--version",), False),
    ("checkov", "checkov", "cli", "Apache-2.0", ("terraform", "k8s", "dockerfile", "cfn"), ("json", "sarif", "cli"), ("python3",), ("cloud_security", "container_security"), "medium", "safe_static", "network-web", "Policy findings need architecture context for false-positive triage.", ("--version",), False),
    ("hadolint", "hadolint", "cli", "GPL-3.0", ("dockerfile",), ("warnings", "json"), (), ("container_security",), "low", "safe_static", "network-web", "Lints Dockerfile AST and shell snippets; does not inspect built layers.", ("--version",), False),
    ("syft", "syft", "cli", "Apache-2.0", ("oci_image", "dir", "archive"), ("spdx", "cyclonedx", "json"), (), ("container_security", "cloud_security"), "medium", "safe_static", "network-web", "SBOM accuracy depends on package metadata remaining in image.", ("version",), False),
    ("cosign", "cosign", "cli", "Apache-2.0", ("oci_image", "blob", "sig"), ("verification", "json"), (), ("container_security", "cloud_security"), "low", "safe_static", "network-web", "Verify expected issuer + identity flags explicitly, not just valid signature.", ("version",), False),
    ("docker_cli", "docker", "cli", "Apache-2.0", ("dockerfile", "image", "container"), ("inspect_json", "sandbox_run"), (), ("container_security", "binary_analysis"), "high", "isolated_sandbox", "network-web", "Always enforce `--network none --read-only --cap-drop ALL` for untrusted runs.", ("--version",), True),
    ("kubectl", "kubectl", "cli", "Apache-2.0", ("yaml", "k8s_manifest"), ("json", "yaml", "dry_run"), (), ("container_security", "cloud_security"), "low", "safe_static", "network-web", "Use `--dry-run=client` / offline manifests to avoid mutating clusters.", ("version", "--client"), False),
    ("helm", "helm", "cli", "Apache-2.0", ("helm_chart", "values_yaml"), ("rendered_yaml",), (), ("container_security", "cloud_security"), "low", "safe_static", "network-web", "Always inspect `helm template` output before applying or scoring.", ("version",), False),
    ("opa", "opa", "cli", "Apache-2.0", ("rego", "json", "yaml"), ("eval_json",), (), ("container_security", "cloud_security"), "low", "safe_static", "network-web", "Verify default-deny rule fallbacks cleanly.", ("version",), False),
    ("gitleaks", "gitleaks", "cli", "MIT", ("git_repo", "dir", "files"), ("json", "sarif"), (), ("osint", "cloud_security", "digital_forensics"), "low", "safe_static", "network-web", "Redact matched secret substrings before including reports externally.", ("version",), False),
    ("trufflehog", "trufflehog", "cli", "AGPL-3.0", ("git_repo", "dir"), ("json",), (), ("osint", "cloud_security", "digital_forensics"), "medium", "safe_static", "network-web", "Always pass `--no-verification` for strictly passive offline scans.", ("--version",), False),
    ("nuclei_ref", "nuclei", "cli", "MIT", ("yaml_template",), ("json", "sarif"), (), ("web_security", "api_security", "cloud_security"), "medium", "passive_network", "network-web", "Strict explicit target authorization required; never scan out-of-scope hosts.", ("-version",), False),
    # ==================== EXPANDED PACK: core (+31 -> 63) ====================
    ("fd", "fd", "cli", "MIT/Apache-2.0", ("directory", "pattern"), ("paths",), (), ("digital_forensics", "miscellaneous"), "low", "safe_static", "core", "Skips hidden/gitignored files unless `-HI` passed.", ("--version",), False),
    ("bat", "bat", "cli", "MIT/Apache-2.0", ("text", "source"), ("highlighted_text",), (), ("miscellaneous", "programming"), "low", "safe_static", "core", "Pass `--plain` when piping into automated parsers.", ("--version",), False),
    ("wc", "wc", "cli", "GPL-3.0", ("text", "binary"), ("counts",), ("coreutils",), ("miscellaneous", "digital_forensics"), "low", "safe_static", "core", "Byte vs character count differs for UTF-8.", ("--version",), False),
    ("head", "head", "cli", "GPL-3.0", ("text", "binary"), ("slice",), ("coreutils",), ("miscellaneous", "digital_forensics"), "low", "safe_static", "core", "Use `-c` for exact binary header slicing.", ("--version",), False),
    ("tail", "tail", "cli", "GPL-3.0", ("text", "binary"), ("slice",), ("coreutils",), ("miscellaneous", "digital_forensics"), "low", "safe_static", "core", "Use `-c` to inspect EOF overlays safely.", ("--version",), False),
    ("dd", "dd", "cli", "GPL-3.0", ("binary", "img"), ("slice",), ("coreutils",), ("digital_forensics", "steganography"), "medium", "safe_static", "core", "Double-check `if=` vs `of=` to never overwrite originals.", ("--version",), False),
    ("stat", "stat", "cli", "GPL-3.0", ("any_file",), ("metadata",), ("coreutils",), ("digital_forensics", "miscellaneous"), "low", "safe_static", "core", "MACB timestamps reflect host filesystem, not original capture.", ("--version",), False),
    ("sha1sum", "sha1sum", "cli", "GPL-3.0", ("any_file",), ("hex_digest",), ("coreutils",), ("digital_forensics", "cryptography"), "low", "safe_static", "core", "Legacy digest; prefer SHA-256 for integrity proofs.", ("--version",), False),
    ("sha512sum", "sha512sum", "cli", "GPL-3.0", ("any_file",), ("hex_digest",), ("coreutils",), ("digital_forensics", "cryptography"), "low", "safe_static", "core", "Larger digest string than SHA-256.", ("--version",), False),
    ("b2sum", "b2sum", "cli", "GPL-3.0", ("any_file",), ("hex_digest",), ("coreutils",), ("digital_forensics", "cryptography"), "low", "safe_static", "core", "Confirm BLAKE2b vs BLAKE2s output length.", ("--version",), False),
    ("cksum", "cksum", "cli", "GPL-3.0", ("any_file",), ("crc32_size",), ("coreutils",), ("miscellaneous", "digital_forensics"), "low", "safe_static", "core", "POSIX CRC-32 differs from IEEE 802.3 zlib CRC-32.", ("--version",), False),
    ("iconv", "iconv", "cli", "LGPL-2.1", ("text",), ("reencoded_text",), ("glibc",), ("miscellaneous", "digital_forensics"), "low", "safe_static", "core", "Transliteration drops unmappable bytes silently if `-c` set.", ("--version",), False),
    ("nkf", "nkf", "cli", "zlib-like", ("text",), ("utf8_text",), (), ("miscellaneous",), "low", "safe_static", "core", "Primarily focused on Japanese legacy encodings.", ("--version",), False),
    ("rev", "rev", "cli", "BSD-3-Clause", ("text",), ("reversed_lines",), ("util-linux",), ("cryptography", "miscellaneous"), "low", "safe_static", "core", "Operates line-by-line rather than reversing raw byte blobs.", ("--version",), False),
    ("tac", "tac", "cli", "GPL-3.0", ("text",), ("reversed_order",), ("coreutils",), ("digital_forensics", "miscellaneous"), "low", "safe_static", "core", "Reverses line order, not characters within lines.", ("--version",), False),
    ("fold", "fold", "cli", "GPL-3.0", ("text",), ("wrapped_text",), ("coreutils",), ("miscellaneous",), "low", "safe_static", "core", "Useful for chunking long hex/base64 rows.", ("--version",), False),
    ("paste", "paste", "cli", "GPL-3.0", ("text",), ("merged_columns",), ("coreutils",), ("miscellaneous",), "low", "safe_static", "core", "Misaligns silently if input files differ in line count.", ("--version",), False),
    ("join", "join", "cli", "GPL-3.0", ("sorted_text",), ("joined_text",), ("coreutils",), ("osint", "miscellaneous"), "low", "safe_static", "core", "Requires pre-sorted join keys in identical locale.", ("--version",), False),
    ("comm", "comm", "cli", "GPL-3.0", ("sorted_text",), ("set_diff",), ("coreutils",), ("osint", "digital_forensics"), "low", "safe_static", "core", "Unsorted inputs miss matching lines.", ("--version",), False),
    ("tee", "tee", "cli", "GPL-3.0", ("stdin",), ("stdout", "file"), ("coreutils",), ("miscellaneous",), "low", "safe_static", "core", "Avoid redirecting over original challenge artifacts.", ("--version",), False),
    ("xargs", "xargs", "cli", "GPL-3.0", ("stdin",), ("commands",), ("findutils",), ("miscellaneous",), "low", "safe_static", "core", "Always pair with `-0` and `find -print0` for spaced filenames.", ("--version",), False),
    ("find", "find", "cli", "GPL-3.0", ("directory",), ("paths",), ("findutils",), ("digital_forensics", "miscellaneous"), "low", "safe_static", "core", "Avoid `-exec` on untrusted filenames without `--`.", ("--version",), False),
    ("lz4", "lz4", "cli", "BSD-2-Clause", ("lz4",), ("bytes",), (), ("digital_forensics", "miscellaneous"), "low", "safe_static", "core", "Raw block format lacks framing headers unless wrapped.", ("--version",), False),
    ("cpio", "cpio", "cli", "GPL-3.0", ("cpio", "initramfs"), ("listing", "files"), (), ("digital_forensics", "reverse_engineering"), "low", "safe_static", "core", "List with `-t` first to inspect absolute/traversal paths.", ("--version",), False),
    ("unrar", "unrar", "cli", "Freeware", ("rar",), ("listing", "files"), (), ("digital_forensics", "miscellaneous"), "medium", "safe_static", "core", "Use `l` listing mode before extraction; proprietary codec.", ("-v",), False),
    ("hexdiff", "dhex", "cli", "GPL-2.0", ("binary",), ("diff_view",), ("ncurses",), ("steganography", "digital_forensics"), "low", "interactive_gui", "core", "Interactive terminal diff; script batch diffs via Python.", ("-h",), False),
    ("fzf", "fzf", "cli", "MIT", ("stdin",), ("selection",), (), ("miscellaneous",), "low", "interactive_gui", "core", "Interactive fuzzy picker; unsuitable for headless loops.", ("--version",), False),
    ("yq_py", "yq", "python_lib", "Apache-2.0", ("yaml", "xml"), ("json",), ("jq",), ("cloud_security", "api_security"), "low", "library_api", "core", "Python wrapper around jq with XML/TOML helpers.", (), False),
    ("chardet", "chardet", "python_lib", "LGPL-2.1", ("bytes",), ("encoding_guess",), (), ("miscellaneous", "digital_forensics"), "low", "library_api", "core", "Short inputs yield low-confidence charset guesses.", (), False),
    ("charset_normalizer", "charset_normalizer", "python_lib", "MIT", ("bytes",), ("encoding_guess",), (), ("miscellaneous", "digital_forensics"), "low", "library_api", "core", "Heuristic encoding detector; inspect raw bytes on ambiguity.", (), False),
    ("duckdb_py", "duckdb", "python_lib", "MIT", ("csv", "parquet", "json", "sqlite"), ("rows",), (), ("osint", "digital_forensics", "programming"), "medium", "library_api", "core", "Disable external network extensions when querying local evidence.", (), False),
    # ==================== EXPANDED PACK: crypto-math (+33 -> 63) ====================
    ("yafu", "yafu", "cli", "Public Domain", ("int",), ("factors",), ("gmp",), ("cryptography", "mathematics"), "high", "safe_static", "crypto-math", "Best for composite integers up to ~100 digits locally.", ("-h",), False),
    ("cado_nfs", "cado-nfs", "cli", "LGPL-2.1", ("int",), ("factors",), ("gmp", "python3"), ("cryptography", "mathematics"), "high", "safe_static", "crypto-math", "Heavy CPU/RAM NFS factoring; educational labs only.", ("--help",), False),
    ("pari_gp", "gp", "cli", "GPL-2.0+", ("math", "ecc", "poly"), ("text",), ("libpari",), ("mathematics", "cryptography"), "medium", "safe_static", "crypto-math", "Increase `parisizemax` explicitly for large curves.", ("--version",), False),
    ("flint_py", "flint", "python_lib", "MIT", ("int", "poly", "matrix"), ("exact_obj",), ("libflint",), ("mathematics", "cryptography"), "medium", "library_api", "crypto-math", "Native library dependency required for wheel builds.", (), False),
    ("fplll_cli", "fplll", "cli", "LGPL-2.1", ("matrix",), ("reduced_matrix",), ("gmp", "mpfr"), ("cryptography", "mathematics"), "high", "safe_static", "crypto-math", "Requires properly scaled integer lattice basis input.", ("--help",), False),
    ("pynacl", "nacl", "python_lib", "Apache-2.0", ("bytes", "keys"), ("bytes",), ("libsodium",), ("cryptography",), "low", "library_api", "crypto-math", "Enforces safe NaCl constructions; avoids textbook primitives.", (), False),
    ("bcrypt_py", "bcrypt", "python_lib", "Apache-2.0", ("password", "hash"), ("bool", "mcf"), (), ("cryptography", "web_security"), "low", "library_api", "crypto-math", "Truncates inputs past 72 bytes per classic bcrypt spec.", (), False),
    ("asn1crypto", "asn1crypto", "python_lib", "MIT", ("der", "pem", "x509"), ("asn1_obj",), (), ("cryptography", "network_forensics"), "low", "library_api", "crypto-math", "Lenient BER parsing requires strict checks for signatures.", (), False),
    ("jwcrypto", "jwcrypto", "python_lib", "LGPL-3.0", ("jwk", "jws", "jwe"), ("json", "token"), ("cryptography",), ("api_security", "cryptography"), "low", "library_api", "crypto-math", "Pin expected key types and algorithms explicitly.", (), False),
    ("authlib_py", "authlib", "python_lib", "BSD-3-Clause", ("oauth", "oidc", "jose"), ("json", "token"), ("cryptography",), ("api_security", "cryptography"), "low", "library_api", "crypto-math", "Configure strict issuer/audience/redirect validators.", (), False),
    ("reedsolo", "reedsolo", "python_lib", "Unlicense", ("bytes", "rs_params"), ("decoded_bytes",), (), ("cryptography", "steganography", "mathematics"), "low", "library_api", "crypto-math", "Needs correct nsym and generator polynomial parameters.", (), False),
    ("cvc5_cli", "cvc5", "cli", "BSD-3-Clause", ("smt2",), ("model", "sat/unsat"), (), ("mathematics", "reverse_engineering", "programming"), "high", "safe_static", "crypto-math", "Strong string/BV solver; set `--tlimit` timeout caps.", ("--version",), False),
    ("cadical", "cadical", "cli", "MIT", ("dimacs_cnf",), ("sat_model",), (), ("mathematics", "cryptography", "programming"), "high", "safe_static", "crypto-math", "Accepts DIMACS CNF only; encode XOR clauses separately.", ("--version",), False),
    ("kissat", "kissat", "cli", "MIT", ("dimacs_cnf",), ("sat_model",), (), ("mathematics", "programming"), "high", "safe_static", "crypto-math", "No incremental API; best for single-shot CNF instances.", ("--version",), False),
    ("cryptominisat", "cryptominisat5", "cli", "MIT", ("dimacs_cnf", "xor_clauses"), ("sat_model",), (), ("cryptography", "mathematics"), "high", "safe_static", "crypto-math", "Native XOR Gaussian elimination aids LFSR/cipher study.", ("--version",), False),
    ("pysat_lib", "pysat", "python_lib", "MIT", ("cnf_clauses",), ("model",), (), ("mathematics", "programming"), "medium", "library_api", "crypto-math", "Remember variable IDs are 1-indexed integers.", (), False),
    ("ortools", "ortools", "python_lib", "Apache-2.0", ("cp_sat_model", "lp"), ("solution",), (), ("mathematics", "programming"), "medium", "library_api", "crypto-math", "Set solver time limits and integer bounds cleanly.", (), False),
    ("pulp_py", "pulp", "python_lib", "MIT", ("lp", "ilp"), ("solution",), (), ("mathematics", "programming"), "low", "library_api", "crypto-math", "Check solver optimality status before trusting variables.", (), False),
    ("networkx", "networkx", "python_lib", "BSD-3-Clause", ("graph",), ("paths", "flows", "metrics"), (), ("mathematics", "programming", "osint"), "low", "library_api", "crypto-math", "Pure-Python; switch to igraph/scipy for >100k nodes.", (), False),
    ("ciphey", "ciphey", "cli", "MIT", ("ciphertext",), ("plaintext",), ("python3",), ("cryptography", "miscellaneous"), "medium", "safe_static", "crypto-math", "Heuristic automated decoder; verify outputs manually.", ("--help",), False),
    ("base58_py", "base58", "python_lib", "MIT", ("text", "bytes"), ("bytes", "text"), (), ("cryptography", "miscellaneous"), "low", "library_api", "crypto-math", "Bitcoin vs Ripple vs Flickr alphabets differ.", (), False),
    ("pyotp", "pyotp", "python_lib", "MIT", ("base32_seed",), ("otp_code",), (), ("api_security", "cryptography"), "low", "library_api", "crypto-math", "Verify clock skew window and SHA-1/256/512 digest param.", (), False),
    ("cbor2", "cbor2", "python_lib", "MIT", ("cbor_bytes",), ("python_obj",), (), ("api_security", "cryptography", "miscellaneous"), "low", "library_api", "crypto-math", "Cap recursion depth on untrusted CBOR payloads.", (), False),
    ("msgpack_py", "msgpack", "python_lib", "Apache-2.0", ("msgpack_bytes",), ("python_obj",), (), ("miscellaneous", "programming"), "low", "library_api", "crypto-math", "Enforce `strict_map_key=True` and size limits.", (), False),
    ("symengine_py", "symengine", "python_lib", "MIT", ("expr",), ("symbolic_obj",), ("gmp",), ("mathematics",), "low", "library_api", "crypto-math", "Fast C++ symbolic core; narrower API than full SymPy.", (), False),
    ("cvxpy", "cvxpy", "python_lib", "Apache-2.0", ("convex_problem",), ("solution",), ("numpy", "scipy"), ("mathematics",), "medium", "library_api", "crypto-math", "Only accepts DCP-compliant convex formulations.", (), False),
    ("pyopenssl", "OpenSSL", "python_lib", "Apache-2.0", ("pem", "x509", "tls"), ("cert_obj",), ("cryptography",), ("cryptography", "network_forensics"), "low", "library_api", "crypto-math", "Prefer `cryptography` directly for new integrations.", (), False),
    ("cert_sha", "keytool", "cli", "GPL-2.0", ("jks", "pkcs12", "x509"), ("text",), ("jdk",), ("cryptography", "reverse_engineering"), "low", "safe_static", "crypto-math", "Use `-list -v` strictly read-only on keystore copies.", ("-help",), False),
    ("age_cli", "age", "cli", "BSD-3-Clause", ("age_file",), ("bytes",), (), ("cryptography",), "low", "safe_static", "crypto-math", "Modern AEAD file format; inspect recipient headers.", ("--version",), False),
    ("minisign", "minisign", "cli", "ISC", ("sig", "pubkey", "file"), ("verification",), (), ("cryptography", "container_security"), "low", "safe_static", "crypto-math", "Ed25519 signature verifier; verify trusted public key.", ("-v",), False),
    ("ssh_keygen", "ssh-keygen", "cli", "BSD", ("ssh_key", "cert"), ("fingerprint", "text"), ("openssh",), ("cryptography", "cloud_security"), "low", "safe_static", "crypto-math", "Use `-lf` / `-L` read-only to inspect keys and certs.", ("-V",), False),
    ("bc_calc", "bc", "cli", "GPL-3.0", ("math_expr",), ("bigint_text",), (), ("mathematics", "cryptography"), "low", "safe_static", "crypto-math", "Arbitrary-precision CLI calculator; `ibase`/`obase` sensitive.", ("--version",), False),
    ("dc_calc", "dc", "cli", "GPL-3.0", ("rpn_expr",), ("bigint_text",), (), ("mathematics", "cryptography"), "low", "safe_static", "crypto-math", "Reverse-Polish calculator; watch `16i` input radix.", ("--version",), False),
    # ==================== EXPANDED PACK: re-pwn (+27 -> 63) ====================
    ("androguard_cli", "androguard", "cli", "Apache-2.0", ("apk", "dex", "axml"), ("json", "text"), ("python3",), ("reverse_engineering", "digital_forensics"), "medium", "safe_static", "re-pwn", "Static Dalvik analyzer; pair with `jadx` for readability.", ("--version",), False),
    ("dex2jar", "d2j-dex2jar", "cli", "Apache-2.0", ("dex", "apk"), ("jar",), ("java",), ("reverse_engineering",), "medium", "safe_static", "re-pwn", "May drop rare Dalvik opcodes; cross-check smali.", ("-h",), False),
    ("baksmali", "baksmali", "cli", "BSD-3-Clause", ("dex",), ("smali",), ("java",), ("reverse_engineering",), "low", "safe_static", "re-pwn", "Faithful Dalvik disassembly without Java decompiler guesses.", ("--version",), False),
    ("smali", "smali", "cli", "BSD-3-Clause", ("smali",), ("dex",), ("java",), ("reverse_engineering",), "low", "safe_static", "re-pwn", "Use strictly on scratch copies in lab analysis.", ("--version",), False),
    ("apkid", "apkid", "cli", "GPL-3.0", ("apk", "dex"), ("json", "text"), ("yara",), ("reverse_engineering",), "low", "safe_static", "re-pwn", "Identifies compilers/packers; not a malware verdict.", ("--version",), False),
    ("capa", "capa", "cli", "Apache-2.0", ("elf", "pe", "shellcode"), ("json", "text"), ("vivisect",), ("reverse_engineering", "binary_analysis"), "high", "safe_static", "re-pwn", "Rule-based capability tagging; verify key functions manually.", ("--version",), False),
    ("floss", "floss", "cli", "Apache-2.0", ("elf", "pe"), ("strings", "json"), ("vivisect",), ("reverse_engineering",), "high", "safe_static", "re-pwn", "Emulation-assisted static string decoder; cap runtime.", ("--version",), False),
    ("ilspycmd", "ilspycmd", "cli", "MIT", ("dotnet_dll", "exe"), ("csharp_src",), ("dotnet",), ("reverse_engineering",), "medium", "safe_static", "re-pwn", ".NET IL decompiler; verify obfuscated control flow.", ("--version",), False),
    ("uncompyle6", "uncompyle6", "cli", "GPL-3.0", ("pyc",), ("python_src",), ("xdis",), ("reverse_engineering",), "low", "safe_static", "re-pwn", "Covers CPython 2.x–3.8; newer versions need `pydisasm`/`pycdc`.", ("--version",), False),
    ("pydisasm", "pydisasm", "cli", "GPL-3.0", ("pyc",), ("bytecode_text",), ("xdis",), ("reverse_engineering",), "low", "safe_static", "re-pwn", "Safe static bytecode listing without importing untrusted `.pyc`.", ("--version",), False),
    ("pycdc", "pycdc", "cli", "GPL-3.0", ("pyc",), ("python_src",), (), ("reverse_engineering",), "low", "safe_static", "re-pwn", "Experimental opcodes in latest Python may produce partial AST.", ("--help",), False),
    ("wasm_objdump", "wasm-objdump", "cli", "Apache-2.0", ("wasm",), ("sections", "disasm"), ("wabt",), ("reverse_engineering",), "low", "safe_static", "re-pwn", "Static section and import/export table inspection.", ("--version",), False),
    ("wasm_decompile", "wasm-decompile", "cli", "Apache-2.0", ("wasm",), ("pseudo_c",), ("wabt",), ("reverse_engineering",), "low", "safe_static", "re-pwn", "Readable pseudo-C view; verify stack types against WAT.", ("--version",), False),
    ("rustfilt", "rustfilt", "cli", "Apache-2.0", ("mangled_symbol",), ("rust_symbol",), (), ("reverse_engineering", "binary_analysis"), "low", "safe_static", "re-pwn", "Handles Rust legacy and v0 mangling schemes.", ("--version",), False),
    ("llvm_objdump", "llvm-objdump", "cli", "Apache-2.0", ("elf", "pe", "macho", "wasm"), ("asm", "headers"), ("llvm",), ("reverse_engineering", "binary_analysis"), "low", "safe_static", "re-pwn", "Supports multi-arch disassembly uniformly.", ("--version",), False),
    ("llvm_readobj", "llvm-readobj", "cli", "Apache-2.0", ("elf", "pe", "macho"), ("headers", "json"), ("llvm",), ("reverse_engineering", "binary_analysis"), "low", "safe_static", "re-pwn", "Structured `--elf-output-style=JSON` output for parsers.", ("--version",), False),
    ("bloaty", "bloaty", "cli", "Apache-2.0", ("elf", "pe", "macho", "wasm"), ("section_report",), (), ("reverse_engineering", "binary_analysis"), "low", "safe_static", "re-pwn", "Highlights anomalously bloated data/resource sections.", ("--version",), False),
    ("kaitai_ksc", "kaitai-struct-compiler", "cli", "GPL-3.0", ("ksy",), ("parser_code",), ("java",), ("reverse_engineering", "digital_forensics"), "low", "safe_static", "re-pwn", "Compiles declarative binary format specs safely.", ("--version",), False),
    ("frida_cli", "frida", "cli", "wxWindows-3.1", ("pid", "app"), ("trace",), ("python3",), ("reverse_engineering", "binary_analysis"), "medium", "isolated_sandbox", "re-pwn", "Dynamic tracing strictly in authorized isolated lab.", ("--version",), False),
    ("lldb", "lldb", "cli", "Apache-2.0", ("elf", "macho", "core"), ("registers", "backtrace"), ("llvm",), ("reverse_engineering", "binary_analysis"), "medium", "isolated_sandbox", "re-pwn", "Execute untrusted binaries strictly in sandbox.", ("--version",), False),
    ("rr", "rr", "cli", "MIT/BSD", ("command",), ("replay_trace",), (), ("binary_analysis", "reverse_engineering"), "high", "isolated_sandbox", "re-pwn", "Requires perf counters and isolated VM/lab host.", ("--version",), False),
    ("bwrap", "bwrap", "cli", "LGPL-2.0+", ("command",), ("sandboxed_proc",), (), ("binary_analysis", "container_security"), "low", "isolated_sandbox", "re-pwn", "Unprivileged user/mount/net namespace sandbox wrapper.", ("--version",), False),
    ("nsjail", "nsjail", "cli", "Apache-2.0", ("command",), ("sandboxed_proc",), (), ("binary_analysis", "container_security"), "low", "isolated_sandbox", "re-pwn", "CTF-grade namespace + cgroup + seccomp isolator.", ("--help",), False),
    ("bandit", "bandit", "cli", "Apache-2.0", ("python_src",), ("json", "sarif", "text"), ("python3",), ("web_security", "binary_analysis", "api_security"), "low", "safe_static", "re-pwn", "AST linter for common Python security flaws.", ("--version",), False),
    ("shellcheck", "shellcheck", "cli", "GPL-3.0", ("sh", "bash"), ("warnings", "json"), (), ("cloud_security", "container_security", "programming"), "low", "safe_static", "re-pwn", "Flags quoting, globbing, and injection pitfalls in shell.", ("--version",), False),
    ("ropgadget_ref", "ROPgadget", "cli", "BSD-3-Clause", ("elf", "pe", "macho"), ("gadget_list",), ("capstone",), ("binary_analysis",), "medium", "safe_static", "re-pwn", "Educational static mitigation/surface inventory only.", ("--help",), False),
    ("fickling", "fickling", "cli", "LGPL-3.0", ("pickle",), ("ast", "safety_report"), ("python3",), ("ai_security", "reverse_engineering"), "low", "safe_static", "re-pwn", "Static pickle bytecode inspector — never runs pickle.load!", ("--version",), False),
    # ==================== EXPANDED PACK: forensics-stego (+29 -> 63) ====================
    ("hayabusa", "hayabusa", "cli", "AGPL-3.0", ("evtx",), ("csv", "json", "timeline"), (), ("digital_forensics",), "medium", "safe_static", "forensics-stego", "Sigma-driven EVTX timeline generator; tune profile verbosity.", ("--version",), False),
    ("chainsaw", "chainsaw", "cli", "GPL-3.0", ("evtx", "mft", "hives"), ("json", "csv"), (), ("digital_forensics",), "medium", "safe_static", "forensics-stego", "Requires matching Sigma mapping files for custom logs.", ("--version",), False),
    ("plaso", "log2timeline.py", "cli", "Apache-2.0", ("dd", "img", "dir"), ("plaso_db",), ("python3",), ("digital_forensics",), "high", "safe_static", "forensics-stego", "Large images generate huge storage files; filter parsers.", ("--version",), False),
    ("psort", "psort.py", "cli", "Apache-2.0", ("plaso_db",), ("csv", "timeline"), ("plaso",), ("digital_forensics",), "medium", "safe_static", "forensics-stego", "Filter time slices to prevent giant CSV exports.", ("--version",), False),
    ("evtx_dump", "evtx_dump.py", "cli", "Apache-2.0", ("evtx",), ("xml",), ("python-evtx",), ("digital_forensics",), "low", "safe_static", "forensics-stego", "Pure-Python parser; Rust `evtx` is faster on multi-GB logs.", ("--help",), False),
    ("olevba", "olevba", "cli", "BSD-like", ("docm", "xlsm", "ole2"), ("macro_text", "indicators"), ("oletools",), ("digital_forensics",), "low", "safe_static", "forensics-stego", "Static macro extraction only; never enable execution.", ("--version",), False),
    ("mraptor", "mraptor", "cli", "BSD-like", ("docm", "ole2"), ("risk_flags",), ("oletools",), ("digital_forensics",), "low", "safe_static", "forensics-stego", "Heuristic macro triage; follow up with `olevba`.", ("--version",), False),
    ("oleid", "oleid", "cli", "BSD-like", ("ole2", "ooxml"), ("indicators",), ("oletools",), ("digital_forensics",), "low", "safe_static", "forensics-stego", "Triage summary for encryption, macros, and embedded objects.", ("--version",), False),
    ("rtfobj", "rtfobj", "cli", "BSD-like", ("rtf",), ("embedded_objects",), ("oletools",), ("digital_forensics",), "low", "safe_static", "forensics-stego", "Extracts embedded objects safely without rendering RTF.", ("--version",), False),
    ("pikepdf", "pikepdf", "python_lib", "MPL-2.0", ("pdf",), ("pdf_obj",), ("qpdf",), ("digital_forensics", "steganography"), "low", "library_api", "forensics-stego", "Read-only object inspection backed by QPDF.", (), False),
    ("pypdf", "pypdf", "python_lib", "BSD-3-Clause", ("pdf",), ("text", "metadata", "attachments"), (), ("digital_forensics", "steganography"), "low", "library_api", "forensics-stego", "Handle encrypted PDFs and stream size limits gracefully.", (), False),
    ("pdfinfo", "pdfinfo", "cli", "GPL-2.0", ("pdf",), ("metadata",), ("poppler-utils",), ("digital_forensics", "osint"), "low", "safe_static", "forensics-stego", "Reads Info/XMP metadata without rendering pages.", ("-v",), False),
    ("pdftotext", "pdftotext", "cli", "GPL-2.0", ("pdf",), ("text",), ("poppler-utils",), ("digital_forensics", "osint"), "low", "safe_static", "forensics-stego", "May miss white-on-white OCR text or vector glyphs.", ("-v",), False),
    ("pdfimages", "pdfimages", "cli", "GPL-2.0", ("pdf",), ("images",), ("poppler-utils",), ("digital_forensics", "steganography"), "low", "safe_static", "forensics-stego", "List embedded streams via `-list` before dumping.", ("-v",), False),
    ("exiv2", "exiv2", "cli", "GPL-2.0+", ("jpg", "png", "tiff", "webp"), ("exif", "xmp", "iptc"), (), ("steganography", "digital_forensics", "osint"), "low", "safe_static", "forensics-stego", "Read with `-pa` to avoid modifying original media.", ("-V",), False),
    ("metaflac", "metaflac", "cli", "BSD-3-Clause", ("flac",), ("tags", "blocks"), ("flac",), ("steganography", "digital_forensics"), "low", "safe_static", "forensics-stego", "Use `--list` to reveal custom APPLICATION/PICTURE blocks.", ("--version",), False),
    ("mp4dump", "mp4dump", "cli", "GPL-2.0", ("mp4", "m4a", "mov"), ("atom_tree",), ("Bento4",), ("steganography", "digital_forensics"), "low", "safe_static", "forensics-stego", "Flags non-standard atoms and trailing overlay bytes.", ("--help",), False),
    ("mediainfo", "mediainfo", "cli", "BSD-2-Clause", ("mp4", "mkv", "wav", "jpg"), ("text", "json"), (), ("steganography", "digital_forensics"), "low", "safe_static", "forensics-stego", "Summary view; inspect raw atoms for hidden tags.", ("--version",), False),
    ("identify_im", "identify", "cli", "ImageMagick", ("png", "jpg", "gif", "bmp"), ("geometry", "metadata"), ("imagemagick",), ("steganography",), "low", "safe_static", "forensics-stego", "Pass `-verbose` carefully on large untrusted files.", ("-version",), False),
    ("stegexpose", "stegexpose", "cli", "MIT", ("png", "bmp"), ("steganalysis_score",), ("java",), ("steganography",), "low", "safe_static", "forensics-stego", "Statistical detector prone to false hits on noisy photos.", ("--help",), False),
    ("soundfile_py", "soundfile", "python_lib", "BSD-3-Clause", ("wav", "flac", "ogg"), ("samples_array",), ("libsndfile", "numpy"), ("steganography",), "low", "library_api", "forensics-stego", "Read integer PCM (`dtype='int16'`) to preserve exact LSBs.", (), False),
    ("librosa_py", "librosa", "python_lib", "ISC", ("wav", "mp3", "flac"), ("stft", "mfcc"), ("numpy", "scipy"), ("steganography",), "medium", "library_api", "forensics-stego", "Float normalization alters raw LSB values.", (), False),
    ("mutagen_py", "mutagen", "python_lib", "GPL-2.0", ("mp3", "flac", "mp4", "ogg"), ("tags_dict",), (), ("steganography", "digital_forensics"), "low", "library_api", "forensics-stego", "Reads ID3/Vorbis/MP4 metadata without decoding audio.", (), False),
    ("zxing_cpp", "zxingcpp", "python_lib", "Apache-2.0", ("image_array",), ("barcodes",), ("numpy",), ("steganography",), "low", "library_api", "forensics-stego", "Decodes QR, DataMatrix, Aztec, and PDF417 codes.", (), False),
    ("fonttools_py", "fontTools", "python_lib", "MIT", ("ttf", "otf", "woff"), ("glyph_tables",), (), ("steganography", "digital_forensics"), "low", "library_api", "forensics-stego", "Reveals hidden glyphs, cmap remappings, and XML comments.", (), False),
    ("photorec", "photorec", "cli", "GPL-2.0", ("dd", "img"), ("carved_files",), ("testdisk",), ("digital_forensics",), "medium", "safe_static", "forensics-stego", "Carves to separate output directory; never target evidence disk.", ("/version",), False),
    ("ewfinfo", "ewfinfo", "cli", "LGPL-3.0", ("e01",), ("metadata",), ("libewf",), ("digital_forensics",), "low", "safe_static", "forensics-stego", "Verify embedded MD5/SHA-1 acquisition hashes.", ("-V",), False),
    ("dfvfs_py", "dfvfs", "python_lib", "Apache-2.0", ("e01", "dd", "vmdk", "qcow2"), ("vfs_tree",), ("python3",), ("digital_forensics",), "medium", "library_api", "forensics-stego", "Read-only virtual filesystem abstraction over forensic images.", (), False),
    ("yara_x", "yr", "cli", "BSD-3-Clause", ("yar", "file", "dir"), ("matches", "json"), (), ("digital_forensics", "reverse_engineering"), "low", "safe_static", "forensics-stego", "Rust rewrite of YARA; verify minor syntax differences.", ("--version",), False),
    # ==================== EXPANDED PACK: network-web (+27 -> 63) ====================
    ("mergecap", "mergecap", "cli", "GPL-2.0", ("pcap", "pcapng"), ("merged_pcap",), ("wireshark-common",), ("network_forensics",), "low", "safe_static", "network-web", "Merges captures chronologically; mind timezone offsets.", ("--version",), False),
    ("reordercap", "reordercap", "cli", "GPL-2.0", ("pcap", "pcapng"), ("ordered_pcap",), ("wireshark-common",), ("network_forensics",), "low", "safe_static", "network-web", "Sorts out-of-order frames prior to TCP stream analysis.", ("--version",), False),
    ("dpkt_py", "dpkt", "python_lib", "BSD-3-Clause", ("pcap",), ("packet_objs",), (), ("network_forensics", "programming"), "low", "library_api", "network-web", "Fast streaming parser; lacks Scapy's deep protocol decoders.", (), False),
    ("pyshark_py", "pyshark", "python_lib", "MIT", ("pcap", "pcapng"), ("packet_layers",), ("tshark",), ("network_forensics",), "medium", "library_api", "network-web", "Spawns tshark subprocess; slower than native dpkt/scapy.", (), False),
    ("dnspython", "dns", "python_lib", "ISC", ("domain", "dns_msg"), ("records",), (), ("network_forensics", "osint"), "low", "library_api", "network-web", "Set explicit query timeouts for passive lookups.", (), False),
    ("paramiko", "paramiko", "python_lib", "LGPL-2.1", ("ssh", "sftp"), ("session",), ("cryptography",), ("network_forensics", "cloud_security"), "low", "library_api", "network-web", "Always enforce strict host-key verification policy.", (), False),
    ("dnsx", "dnsx", "cli", "MIT", ("domains",), ("dns_json",), (), ("osint", "network_forensics"), "low", "passive_network", "network-web", "Confirm target authorization and rate limits.", ("-version",), False),
    ("httpx_cli", "httpx", "cli", "MIT", ("urls",), ("http_json",), (), ("web_security", "osint"), "low", "passive_network", "network-web", "Authorized targets only; distinguish from Python `httpx` lib.", ("-version",), False),
    ("katana", "katana", "cli", "MIT", ("url",), ("routes", "js_links"), (), ("web_security", "api_security"), "medium", "passive_network", "network-web", "Restrict scope regex and crawl depth tightly.", ("-version",), False),
    ("ffuf", "ffuf", "cli", "MIT", ("url", "wordlist"), ("json",), (), ("web_security", "api_security"), "medium", "passive_network", "network-web", "Strictly authorized CTF/lab targets only with rate caps.", ("-V",), False),
    ("gobuster", "gobuster", "cli", "Apache-2.0", ("url", "wordlist"), ("routes",), (), ("web_security", "osint"), "low", "passive_network", "network-web", "Strictly authorized scope only.", ("version",), False),
    ("nikto", "nikto", "cli", "GPL-2.0", ("url",), ("text", "json"), ("perl",), ("web_security",), "medium", "passive_network", "network-web", "Noisy HTTP header/config scanner; lab scope only.", ("-Version",), False),
    ("whatweb", "whatweb", "cli", "GPL-2.0", ("url",), ("fingerprints", "json"), ("ruby",), ("web_security", "osint"), "low", "passive_network", "network-web", "Passive level 1 avoids aggressive requests.", ("--version",), False),
    ("testssl", "testssl.sh", "cli", "GPL-2.0", ("host_port",), ("tls_json",), ("openssl",), ("network_forensics", "cryptography"), "medium", "passive_network", "network-web", "Authorized targets only; audits TLS ciphers/certs.", ("--version",), False),
    ("sslyze", "sslyze", "cli", "AGPL-3.0", ("host_port",), ("tls_json",), ("python3",), ("network_forensics", "cryptography"), "low", "passive_network", "network-web", "Authorized targets only; verifies ALPN/chain/HSTS.", ("--version",), False),
    ("grpcurl", "grpcurl", "cli", "MIT", ("grpc_endpoint", "proto"), ("json",), (), ("api_security",), "low", "passive_network", "network-web", "Needs reflection enabled or local `.proto` descriptors.", ("--version",), False),
    ("schemathesis", "schemathesis", "cli", "MIT", ("openapi", "graphql"), ("report",), ("python3",), ("api_security",), "medium", "passive_network", "network-web", "Run schema contract checks solely against lab staging.", ("--version",), False),
    ("conftest", "conftest", "cli", "Apache-2.0", ("yaml", "json", "dockerfile"), ("policy_results",), ("opa",), ("cloud_security", "container_security"), "low", "safe_static", "network-web", "Evaluates static configs offline with Rego rules.", ("--version",), False),
    ("kube_bench", "kube-bench", "cli", "Apache-2.0", ("k8s_config",), ("cis_json",), (), ("container_security", "cloud_security"), "low", "safe_static", "network-web", "CIS benchmark audit; verify cluster version mapping.", ("version",), False),
    ("dockle", "dockle", "cli", "Apache-2.0", ("oci_image",), ("lint_json",), (), ("container_security",), "low", "safe_static", "network-web", "Static image layer hygiene; complements Trivy CVEs.", ("--version",), False),
    ("grype", "grype", "cli", "Apache-2.0", ("sbom", "oci_image"), ("cve_json", "sarif"), (), ("container_security", "cloud_security"), "medium", "safe_static", "network-web", "Offline scans require pre-synced vulnerability database.", ("version",), False),
    ("osv_scanner", "osv-scanner", "cli", "Apache-2.0", ("lockfile", "sbom"), ("json", "sarif"), (), ("cloud_security", "container_security", "api_security"), "low", "safe_static", "network-web", "Supports offline mode with local OSV database archive.", ("--version",), False),
    ("skopeo", "skopeo", "cli", "Apache-2.0", ("oci_ref", "oci_dir"), ("manifest_json",), (), ("container_security",), "low", "safe_static", "network-web", "Inspects manifests/digests without pulling full image layers.", ("--version",), False),
    ("dive", "dive", "cli", "MIT", ("oci_image", "tar"), ("layer_report",), (), ("container_security", "digital_forensics"), "medium", "safe_static", "network-web", "Use `--ci` for headless layer efficiency inspection.", ("--version",), False),
    ("tflint", "tflint", "cli", "MPL-2.0", ("terraform",), ("json", "sarif"), (), ("cloud_security",), "low", "safe_static", "network-web", "Catches provider bugs and deprecated IAM blocks offline.", ("--version",), False),
    ("detect_secrets", "detect-secrets", "cli", "Apache-2.0", ("dir", "git_repo"), ("baseline_json",), ("python3",), ("osint", "cloud_security", "digital_forensics"), "low", "safe_static", "network-web", "Generates secret baselines without exposing live values.", ("--version",), False),
    ("prowler", "prowler", "cli", "Apache-2.0", ("cloud_profile", "k8s"), ("ocsf_json", "csv"), ("python3",), ("cloud_security", "container_security"), "high", "passive_network", "network-web", "Read-only CSPM audit requiring explicit account authorization.", ("--version",), False),
]


def _build_tools() -> list[dict[str, Any]]:
    catalog: list[dict[str, Any]] = []
    for i, row in enumerate(_RAW_TOOLS, start=1):
        (
            name,
            bin_or_mod,
            tool_type,
            lic,
            inputs,
            outputs,
            deps,
            specs,
            resource,
            exec_mode,
            pack,
            limitations,
            vargs,
            fast_probe,
        ) = row
        ctf_cats: list[str] = []
        for s in specs:
            for cc in _SPEC_TO_CTF_CATS.get(s, ("miscellaneous",)):
                if cc not in ctf_cats:
                    ctf_cats.append(cc)
        catalog.append(
            {
                "tool_id": f"TOOL-{i:03d}",
                "name": name,
                "binary_or_module": bin_or_mod,
                "tool_type": tool_type,
                "license": lic,
                "supported_inputs": list(inputs),
                "output_formats": list(outputs),
                "dependencies": list(deps),
                "categories": list(specs),
                "ctf_categories": ctf_cats,
                "resource_profile": resource,
                "execution_mode": exec_mode,
                "safe_static": exec_mode in ("safe_static", "library_api", "interactive_gui"),
                "known_limitations": limitations,
                "error_interpretation": (
                    f"Exit 127: `{bin_or_mod}` missing on sanitized PATH; "
                    f"Exit 126: execution mode `{exec_mode}` requires sandbox; "
                    f"Exit 124: command timed out — narrow input slice or flags."
                ),
                "verification_procedure": (
                    f"Verify `{name}` output by checking non-zero artifact hashes, "
                    f"exit code 0, and corroborating findings with one independent tool/parser."
                ),
                "tool_pack": pack,
                "version_args": list(vargs),
                "fast_version_probe": bool(fast_probe),
            }
        )
    return catalog


TOOL_INTELLIGENCE_CATALOG: list[dict[str, Any]] = _build_tools()
TOOL_BY_NAME: dict[str, dict[str, Any]] = {t["name"]: t for t in TOOL_INTELLIGENCE_CATALOG}
TOOL_BY_ID: dict[str, dict[str, Any]] = {t["tool_id"]: t for t in TOOL_INTELLIGENCE_CATALOG}


def get_tool_info(name_or_id: str) -> dict[str, Any] | None:
    """Look up tool capability record by name, binary/module, or `TOOL-XXX` ID."""
    q = str(name_or_id or "").strip()
    if not q:
        return None
    if q.upper() in TOOL_BY_ID:
        return TOOL_BY_ID[q.upper()]
    if q in TOOL_BY_NAME:
        return TOOL_BY_NAME[q]
    ql = q.lower()
    for t in TOOL_INTELLIGENCE_CATALOG:
        if t["name"].lower() == ql or t["binary_or_module"].lower() == ql:
            return t
    return None


def list_tools(*, tool_pack: str | None = None, category: str | None = None, tool_type: str | None = None) -> list[dict[str, Any]]:
    pn = (tool_pack or "").strip().lower()
    cn = (category or "").strip().lower()
    tn = (tool_type or "").strip().lower()
    out: list[dict[str, Any]] = []
    for t in TOOL_INTELLIGENCE_CATALOG:
        if pn and t["tool_pack"].lower() != pn:
            continue
        if cn and cn not in t["categories"] and cn not in t["ctf_categories"]:
            continue
        if tn and t["tool_type"].lower() != tn:
            continue
        out.append(t)
    return out


def tool_stats() -> dict[str, Any]:
    by_pack: dict[str, int] = {}
    by_type: dict[str, int] = {}
    for t in TOOL_INTELLIGENCE_CATALOG:
        by_pack[t["tool_pack"]] = by_pack.get(t["tool_pack"], 0) + 1
        by_type[t["tool_type"]] = by_type.get(t["tool_type"], 0) + 1
    return {
        "total_tools": len(TOOL_INTELLIGENCE_CATALOG),
        "unique_ids": len(TOOL_BY_ID),
        "unique_names": len(TOOL_BY_NAME),
        "packs": list(TOOL_PACKS.keys()),
        "by_pack": by_pack,
        "by_type": by_type,
    }


def _probe_version(path: str, vargs: list[str]) -> str:
    if not vargs or not is_safe_host_executable(path):
        return "installed"
    try:
        proc = subprocess.run([path, *vargs], capture_output=True, text=True, timeout=1.5)
        raw = (proc.stdout or proc.stderr or "").strip().splitlines()
        return raw[0][:120] if raw else "installed"
    except Exception:
        return "installed"


def discover_safe_host_tools(*, probe_versions: bool = True, max_workers: int = 8) -> dict[str, dict[str, Any]]:
    """
    Safely discover installed CLI tools & Python libraries strictly via
    `get_sanitized_host_path()` and `is_safe_host_executable()` so NO symlink
    or directory pointing into `/.strix` or `strix-portable` is ever stat()-ed.
    """
    safe_path = get_sanitized_host_path()
    found: dict[str, dict[str, Any]] = {}
    to_probe: list[tuple[str, str, list[str]]] = []

    for meta in TOOL_INTELLIGENCE_CATALOG:
        name = meta["name"]
        mod = meta["binary_or_module"]
        ttype = meta["tool_type"]
        if ttype == "python_lib":
            installed = False
            try:
                installed = bool(importlib.util.find_spec(mod) is not None)
            except Exception:
                installed = False
            found[name] = {
                "name": name,
                "installed": installed,
                "path": "",
                "version": "installed" if installed else "",
                "tool_type": ttype,
                "tool_pack": meta["tool_pack"],
                "safe_static": meta["safe_static"],
                "categories": list(meta["ctf_categories"]),
                "specializations": list(meta["categories"]),
            }
            continue
        if ttype in ("webapp", "format_spec", "plugin"):
            found[name] = {
                "name": name,
                "installed": False,
                "path": "",
                "version": "",
                "tool_type": ttype,
                "tool_pack": meta["tool_pack"],
                "safe_static": meta["safe_static"],
                "categories": list(meta["ctf_categories"]),
                "specializations": list(meta["categories"]),
            }
            continue

        resolved = shutil.which(mod, path=safe_path) or ""
        if resolved and not is_safe_host_executable(resolved):
            resolved = ""
        found[name] = {
            "name": name,
            "installed": bool(resolved),
            "path": resolved,
            "version": "installed" if resolved else "",
            "tool_type": ttype,
            "tool_pack": meta["tool_pack"],
            "safe_static": meta["safe_static"],
            "categories": list(meta["ctf_categories"]),
            "specializations": list(meta["categories"]),
        }
        if resolved and probe_versions and meta["fast_version_probe"] and meta["version_args"]:
            to_probe.append((name, resolved, meta["version_args"]))

    if probe_versions and to_probe:
        with ThreadPoolExecutor(max_workers=max(1, min(12, max_workers))) as pool:
            futs = {pool.submit(_probe_version, path, vargs): name for name, path, vargs in to_probe}
            for fut in as_completed(futs):
                nm = futs[fut]
                try:
                    found[nm]["version"] = fut.result()
                except Exception:
                    found[nm]["version"] = "installed"
    return found


# ---------------------------------------------------------------------------
# Structured raw-output-to-observation parsers (13 core tools)
# ---------------------------------------------------------------------------

def _parse_file(stdout: str, stderr: str) -> dict[str, Any]:
    entries = []
    for line in stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        if ":" in line:
            fname, desc = line.split(":", 1)
            entries.append({"target": fname.strip(), "description": desc.strip()})
        else:
            entries.append({"target": "", "description": line})
    return {"format_entries": entries, "count": len(entries)}


def _parse_strings(stdout: str, stderr: str) -> dict[str, Any]:
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    urls = [ln for ln in lines if re.search(r"https?://|wss?://", ln, re.IGNORECASE)][:20]
    paths = [ln for ln in lines if re.match(r"^(?:/[A-Za-z0-9_.-]+){2,}", ln)][:20]
    flags = [ln for ln in lines if re.search(r"\b(?:flag|CTF|FLAG|picoCTF|HTB|THM)\{[^}\r\n]{2,120}\}", ln)][:10]
    return {
        "total_strings": len(lines),
        "sample_strings": lines[:25],
        "urls": urls,
        "paths": paths,
        "flag_candidates": flags,
    }


def _parse_exiftool(stdout: str, stderr: str) -> dict[str, Any]:
    tags: dict[str, str] = {}
    interesting: dict[str, str] = {}
    keys_of_interest = ("comment", "author", "creator", "artist", "software", "gps", "date", "mime", "title", "description", "subject")
    for line in stdout.splitlines():
        if ":" not in line:
            continue
        k, v = line.split(":", 1)
        ks, vs = k.strip(), v.strip()
        if not ks:
            continue
        tags[ks] = vs
        if any(tok in ks.lower() for tok in keys_of_interest):
            interesting[ks] = vs
    return {"tag_count": len(tags), "tags": tags, "interesting_tags": interesting}


def _parse_binwalk(stdout: str, stderr: str) -> dict[str, Any]:
    hits: list[dict[str, Any]] = []
    rx = re.compile(r"^\s*(\d+)\s+(0x[0-9A-Fa-f]+)\s+(.+)$")
    for line in stdout.splitlines():
        m = rx.match(line)
        if m:
            hits.append({"offset_dec": int(m.group(1)), "offset_hex": m.group(2), "description": m.group(3).strip()})
    return {"signature_hits": hits, "count": len(hits)}


def _parse_readelf(stdout: str, stderr: str) -> dict[str, Any]:
    fields: dict[str, str] = {}
    sections: list[str] = []
    segments: list[str] = []
    for line in stdout.splitlines():
        s = line.strip()
        for key in ("Class", "Data", "OS/ABI", "Type", "Machine", "Entry point address"):
            if s.startswith(key + ":"):
                fields[key] = s.split(":", 1)[1].strip()
        msec = re.match(r"^\[\s*\d+\]\s+(\.[A-Za-z0-9_.-]+)\s+", s)
        if msec:
            sections.append(msec.group(1))
        mseg = re.match(r"^(LOAD|INTERP|DYNAMIC|NOTE|GNU_STACK|GNU_RELRO|TLS)\s+", s)
        if mseg:
            segments.append(s[:100])
    return {"header": fields, "sections": sections, "segments": segments}


def _parse_objdump(stdout: str, stderr: str) -> dict[str, Any]:
    functions: list[str] = []
    calls: list[str] = []
    ins_count = 0
    for line in stdout.splitlines():
        mfn = re.match(r"^[0-9a-fA-F]+\s+<([^>]+)>:$", line.strip())
        if mfn:
            functions.append(mfn.group(1))
            continue
        if re.match(r"^\s*[0-9a-fA-F]+:", line):
            ins_count += 1
            mcall = re.search(r"\b(?:callq?|bl|jal)\b[^<\r\n]*<([^>]+)>", line)
            if mcall and mcall.group(1) not in calls:
                calls.append(mcall.group(1))
    return {"functions": functions[:50], "call_targets": calls[:50], "instruction_lines": ins_count}


def _parse_checksec(stdout: str, stderr: str) -> dict[str, Any]:
    text = f"{stdout}\n{stderr}"
    # Strip ANSI color escapes
    clean = re.sub(r"\x1b\[[0-9;]*m", "", text)
    mitigations: dict[str, str] = {}
    patterns = {
        "relro": r"RELRO\s*[:=]\s*([^\r\n]+)",
        "stack_canary": r"(?:Stack|CANARY)\s*[:=]\s*([^\r\n]+)",
        "nx": r"NX\s*[:=]\s*([^\r\n]+)",
        "pie": r"PIE\s*[:=]\s*([^\r\n]+)",
        "fortify": r"FORTIFY\s*[:=]\s*([^\r\n]+)",
        "rpath": r"RPATH\s*[:=]\s*([^\r\n]+)",
        "runpath": r"RUNPATH\s*[:=]\s*([^\r\n]+)",
    }
    for k, rx in patterns.items():
        m = re.search(rx, clean, re.IGNORECASE)
        if m:
            mitigations[k] = m.group(1).strip()
    # Also handle tabular checksec CLI header output
    if not mitigations:
        lines = [ln.strip() for ln in clean.splitlines() if ln.strip()]
        if len(lines) >= 2 and "RELRO" in lines[0] and "CANARY" in lines[0]:
            vals = re.split(r"\s{2,}", lines[1])
            headers = re.split(r"\s{2,}", lines[0])
            for h, v in zip(headers, vals):
                mitigations[h.lower().replace(" ", "_")] = v
    return {"mitigations": mitigations}


def _parse_tshark(stdout: str, stderr: str) -> dict[str, Any]:
    lines = [ln for ln in stdout.splitlines() if ln.strip()]
    protocols: list[dict[str, Any]] = []
    frames: list[str] = []
    prx = re.compile(r"^\s*([a-z0-9_.-]+)\s+frames:(\d+)\s+bytes:(\d+)", re.IGNORECASE)
    for ln in lines:
        mp = prx.match(ln)
        if mp:
            protocols.append({"protocol": mp.group(1), "frames": int(mp.group(2)), "bytes": int(mp.group(3))})
        else:
            frames.append(ln.strip()[:160])
    return {"line_count": len(lines), "protocol_hierarchy": protocols, "sample_frames": frames[:25]}


def _parse_sqlite3(stdout: str, stderr: str) -> dict[str, Any]:
    lines = [ln for ln in stdout.splitlines() if ln.strip()]
    tables = re.findall(r"CREATE\s+TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?[`\"']?([A-Za-z0-9_]+)[`\"']?", stdout, re.IGNORECASE)
    return {"row_count": len(lines), "tables_detected": sorted(set(tables)), "sample_lines": lines[:30]}


def _parse_yara(stdout: str, stderr: str) -> dict[str, Any]:
    matches: list[dict[str, str]] = []
    for line in stdout.splitlines():
        s = line.strip()
        if not s or s.startswith("warning:") or s.startswith("error:"):
            continue
        parts = s.split(None, 1)
        if len(parts) == 2:
            matches.append({"rule": parts[0], "target": parts[1]})
        else:
            matches.append({"rule": parts[0], "target": ""})
    return {"matches": matches, "match_count": len(matches)}


def _parse_openssl(stdout: str, stderr: str) -> dict[str, Any]:
    fields: dict[str, str] = {}
    for line in stdout.splitlines():
        s = line.strip()
        for key in ("Subject:", "Issuer:", "Not Before:", "Not After :", "Public-Key:", "Signature Algorithm:", "Modulus=", "Exponent:", "DNS:"):
            if key in s:
                clean_k = key.rstrip(":= ").lower().replace(" ", "_")
                if key == "DNS:":
                    fields["san_dns"] = s
                else:
                    fields[clean_k] = s.split(":", 1)[-1].split("=", 1)[-1].strip()
    return {"fields": fields, "line_count": len(stdout.splitlines())}


def _parse_zsteg(stdout: str, stderr: str) -> dict[str, Any]:
    findings: list[dict[str, str]] = []
    rx = re.compile(r"^([a-z0-9_,]+)\s+\.\.\s+(text|file|extradata|imagedata|b\d+)?\s*:?\s*(.*)$", re.IGNORECASE)
    for line in stdout.splitlines():
        s = line.strip()
        if not s:
            continue
        m = rx.match(s)
        if m:
            findings.append({"channel": m.group(1), "kind": m.group(2) or "data", "preview": m.group(3).strip()[:160]})
    return {"findings": findings, "count": len(findings)}


def _parse_fls(stdout: str, stderr: str) -> dict[str, Any]:
    entries: list[dict[str, Any]] = []
    rx = re.compile(r"^([rdvl/-]+)\s+(\*)?\s*([0-9-]+):\s*(.+)$")
    for line in stdout.splitlines():
        m = rx.match(line.strip())
        if m:
            entries.append({
                "type": m.group(1),
                "deleted": bool(m.group(2)),
                "inode": m.group(3),
                "path": m.group(4).strip(),
            })
    deleted_count = sum(1 for e in entries if e["deleted"])
    return {"entries": entries, "count": len(entries), "deleted_count": deleted_count}


_OUTPUT_PARSERS = {
    "file": _parse_file,
    "strings": _parse_strings,
    "exiftool": _parse_exiftool,
    "binwalk": _parse_binwalk,
    "readelf": _parse_readelf,
    "objdump": _parse_objdump,
    "checksec": _parse_checksec,
    "tshark": _parse_tshark,
    "sqlite3": _parse_sqlite3,
    "yara": _parse_yara,
    "openssl": _parse_openssl,
    "zsteg": _parse_zsteg,
    "fls": _parse_fls,
}

SUPPORTED_PARSERS: tuple[str, ...] = tuple(sorted(_OUTPUT_PARSERS.keys()))


def _parse_capinfos(stdout: str, stderr: str) -> dict[str, Any]:
    fields: dict[str, str] = {}
    for line in stdout.splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            fields[k.strip().lower().replace(" ", "_")] = v.strip()
    return {"fields": fields, "field_count": len(fields)}


def _parse_nm(stdout: str, stderr: str) -> dict[str, Any]:
    syms: list[dict[str, str]] = []
    for line in stdout.splitlines():
        parts = line.split()
        if len(parts) == 3:
            syms.append({"address": parts[0], "type": parts[1], "name": parts[2]})
        elif len(parts) == 2:
            syms.append({"address": "", "type": parts[0], "name": parts[1]})
    return {"symbols": syms[:100], "symbol_count": len(syms)}


def _parse_size(stdout: str, stderr: str) -> dict[str, Any]:
    rows = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    return {"line_count": len(rows), "rows": rows[:20]}


def _parse_pngcheck(stdout: str, stderr: str) -> dict[str, Any]:
    chunks: list[str] = []
    errors: list[str] = []
    for ln in (stdout + "\n" + stderr).splitlines():
        s = ln.strip()
        if "chunk " in s:
            chunks.append(s[:160])
        elif any(w in s.upper() for w in ("CRC ERROR", "ERROR", "INVALID", "CORRUPT")):
            errors.append(s[:160])
    return {"chunks": chunks[:50], "chunk_count": len(chunks), "errors": errors[:20]}


def _parse_ffprobe(stdout: str, stderr: str) -> dict[str, Any]:
    lines = [ln.strip() for ln in stdout.splitlines() if ln.strip()]
    streams = [ln for ln in lines if "codec_type=" in ln or "Stream #" in ln]
    return {"line_count": len(lines), "streams": streams[:30], "sample": lines[:25]}


def _parse_dig(stdout: str, stderr: str) -> dict[str, Any]:
    answers = [
        ln.strip() for ln in stdout.splitlines()
        if ln.strip() and not ln.strip().startswith(";")
    ]
    return {"answer_records": answers[:50], "count": len(answers)}


# Extended parsers kept separate so `SUPPORTED_PARSERS` preserves the exact 13 baseline names.
EXTENDED_PARSERS: dict[str, Any] = {
    "capinfos": _parse_capinfos,
    "nm": _parse_nm,
    "size": _parse_size,
    "pngcheck": _parse_pngcheck,
    "ffprobe": _parse_ffprobe,
    "dig": _parse_dig,
}


def parse_tool_output(tool_name: str, stdout: str, stderr: str = "") -> dict[str, Any]:
    """Convert raw stdout/stderr from a supported CTF tool into structured observations."""
    t_norm = str(tool_name or "").strip().lower()
    parser = _OUTPUT_PARSERS.get(t_norm) or EXTENDED_PARSERS.get(t_norm)
    if parser is None:
        lines = [ln.strip() for ln in (stdout or "").splitlines() if ln.strip()]
        return {
            "tool": t_norm,
            "parsed": False,
            "observations": {"line_count": len(lines), "preview": lines[:20]},
            "has_error": bool((stderr or "").strip()),
        }
    obs = parser(stdout or "", stderr or "")
    return {
        "tool": t_norm,
        "parsed": True,
        "observations": obs,
        "has_error": bool((stderr or "").strip()),
    }
