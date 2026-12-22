#!/usr/bin/env python3
"""
Compact Domain Matrix for STRIX CTF Methodology & Playbook Expansion
(`intelligence/methodology_expansion_data.py`).

Generates:
- 53 genuinely distinct educational analysis methodologies per specialization
  across all 15 specializations (15 * 53 = 795 expansion records, appended as
  `MTH-226`..`MTH-1020` by `intelligence/methodology_engine.py` -> 1,020 total,
  68 per specialization).
- 30 additional category- and sub-domain-specific educational playbooks
  (`PB-31`..`PB-60`, bringing total playbooks to 60).

Strictly defensive/educational: zero real flags, zero offensive exploit payloads,
and zero hardcoded host paths.
"""
from __future__ import annotations

from typing import Any

# Tuple schema matching `intelligence/methodology_engine.py`:
# (title, subtopic, difficulty, objective, trigger_clues, steps, hints,
#  expected_observations, verification_criteria, applicable_tools, defensive_lesson)
MethodologyRow = tuple[
    str,
    str,
    str,
    str,
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
    str,
]

# (topic_label, subtopic, difficulty, artifact, clues, tools, standard_ref, defense)
TopicMeta = tuple[str, str, str, str, tuple[str, ...], tuple[str, ...], str, str]

# (workflow_suffix, diff_shift, objective_tpl, step1_tpl, step2_tpl, step3_tpl, step4_tpl, hint1_tpl, hint2_tpl, obs_tpl, check_tpl)
WorkflowPhase = tuple[str, int, str, str, str, str, str, str, str, str, str]

_DIFFS: tuple[str, ...] = ("Beginner", "Intermediate", "Advanced", "Expert", "Insane", "Titan")
_DIFF_IDX: dict[str, int] = {d: i for i, d in enumerate(_DIFFS)}


def _shift(base: str, delta: int) -> str:
    return _DIFFS[max(0, min(len(_DIFFS) - 1, _DIFF_IDX.get(base, 1) + delta))]


_WORKFLOWS: tuple[WorkflowPhase, ...] = (
    ("Baseline Discovery & Scoping", -1,
     "Establish a complete read-only inventory and baseline behavior model for {label} across {artifact} references ({ref}).",
     "Hash or snapshot baseline {artifact} metadata and confirm strictly authorized scope.",
     "Enumerate every entrypoint, field, header, or structure governing {label}.",
     "Classify components by trust level, exposure, and compliance with {ref}.",
     "Record structured baseline summary separating confirmed facts from open questions.",
     "Have you captured unmodified baseline {artifact} behavior before testing hypotheses?",
     "Check hidden defaults, secondary versions, and companion files affecting {label}.",
     "Structured baseline inventory covering {label} surfaces and {ref} deviations.",
     "Baseline inventory reproduces identically from a clean read-only copy of {artifact}."),
    ("Structural & Standards Compliance Review", 0,
     "Verify {label} implementations inside {artifact} against canonical grammar, bounds, and RFC/spec invariants ({ref}).",
     "Parse {artifact} using strict schema or format-aware read-only tooling.",
     "Compare observed fields, flags, types, and ordering directly against {ref} rules.",
     "Flag ambiguous defaults, legacy compatibility fallbacks, and missing mandatory checks.",
     "Map each compliance gap to its concrete root-cause class and risk boundary.",
     "Does every field in {artifact} satisfy the strictest interpretation of {ref}?",
     "Avoid regex shortcuts when dedicated spec-compliant parsers exist for {label}.",
     "Clause-by-clause compliance matrix linking {label} anomalies to {ref}.",
     "Every flagged {label} non-compliance cites an exact offset, header, or spec clause."),
    ("Differential & Invariant Hypothesis Testing", 1,
     "Test falsifiable hypotheses about {label} ({artifact}) using paired benign baselines and negative controls.",
     "State one narrow falsifiable hypothesis covering a single {label} assumption.",
     "Collect paired baseline vs controlled benign variation observations in an isolated lab.",
     "Control for caching, jitter, dynamic nonces, and format normalization artifacts.",
     "Retain only hypotheses backed by repeatable deltas and explicitly mark refuted branches.",
     "Are you measuring true {label} variance or unrelated noise like timestamps/caching?",
     "Always run a negative control verifying the expected invariant holds elsewhere.",
     "Paired trial table confirming or refuting the stated {label} invariant.",
     "Observed {label} delta repeats cleanly across three consecutive isolated trials."),
    ("Cross-Component Trust Correlation", 1,
     "Correlate {label} observations across adjacent layers, parsers, or artifacts linked to {artifact} to uncover boundary drift.",
     "Diagram every upstream producer and downstream consumer touching {label} data.",
     "Check encoding, normalization, authorization, and error-handling parity across hops.",
     "Identify subtle mismatches where layer A guarantees an invariant layer B discards.",
     "Consolidate cross-layer findings into an evidence-backed dependency DAG.",
     "What assumption does the downstream consumer make about {label} that upstream skips?",
     "Correlate timestamps, request IDs, and hashes when bridging two {artifact} sources.",
     "Cross-layer trust map documenting exact parity breaks affecting {label}.",
     "Every hop in the {label} boundary map links to independently verified evidence."),
    ("Defensive Remediation & Independent Verification", 2,
     "Design durable {ref}-aligned mitigations for {label} ({artifact}) and confirm elimination via independent regression checks.",
     "Trace each {label} symptom back to its architectural root cause and trust assumption.",
     "Specify least-privilege, strict-validation, or standards-upgrade controls ({defense}).",
     "Define automated negative and positive regression checks inside an isolated harness.",
     "Perform an independent second-method re-check ensuring zero residual defects or decoys.",
     "Does the proposed control fix the underlying {label} class rather than one string?",
     "Confirm benign functionality still passes cleanly after applying {label} hardening.",
     "Remediation card pairing root cause, control diff, and regression test evidence.",
     "Independent verification confirms {label} defect closed with zero regression."),
)

# 11 distinct topics per specialization (11 * 5 = 55 -> first 53 emitted = 795 expansion methodologies)
_TOPICS: dict[str, tuple[TopicMeta, ...]] = {
    "web_security": (
        ("HTTP/2 Request Framing & Downgrade", "http_behavior", "Expert", "HTTP/2 proxy traces", ("http2", "h2c", "downgrade", "pseudo-header"), ("curl", "tshark", "mitmproxy"), "RFC 9113", "enforce end-to-end HTTP/2 and reject ambiguous headers"),
        ("HTTP/3 Alt-Svc & QUIC Origin Isolation", "http_behavior", "Advanced", "QUIC/Alt-Svc captures", ("http3", "quic", "alt-svc", "coalescing"), ("curl", "tshark"), "RFC 9114", "restrict Alt-Svc pinning and validate SNI/Host parity"),
        ("Reverse-Proxy Path Delimiter Normalization", "http_behavior", "Advanced", "proxy/origin configs", ("nginx", "envoy", "proxy_pass", "%2f", "..;"), ("curl", "ripgrep", "mitmproxy"), "RFC 3986", "canonicalize URLs once prior to routing and ACL evaluation"),
        ("CDN Edge Cache-Key & Vary Partitioning", "cache_behavior", "Advanced", "CDN cache headers", ("cdn", "vary", "surrogate", "x-cache", "age"), ("curl", "httpie"), "RFC 9111", "mark dynamic responses private, no-store and align Vary keys"),
        ("CSP Nonce, Trusted Types & DOM Sinks", "browser_security", "Intermediate", "CSP headers & JS bundles", ("csp", "nonce", "trusted-types", "innerhtml"), ("playwright", "ripgrep", "curl"), "W3C CSP3", "deploy strict nonce CSP and enforce Trusted Types sinks"),
        ("PostMessage, COOP/COEP & Frame Isolation", "browser_security", "Intermediate", "cross-origin browser flows", ("postmessage", "coop", "coep", "frame-ancestors"), ("playwright", "curl", "ripgrep"), "W3C Fetch", "check exact event.origin values and set COOP/frame-ancestors"),
        ("Cookie Prefix, SameSite & Session Binding", "session_management", "Beginner", "Set-Cookie traces", ("__host-", "samesite", "httponly", "session"), ("curl", "mitmproxy", "playwright"), "RFC 6265bis", "use __Host- cookies with SameSite=Lax/Strict and rotation"),
        ("Rich-Text, Markdown & SVG Sanitization", "xss_analysis", "Intermediate", "document upload/renderers", ("markdown", "dompurify", "svg", "sanitizer"), ("playwright", "python3", "ripgrep"), "CWE-79", "sanitize final rendered HTML via allowlists and isolate SVGs"),
        ("ORM Identifier & Raw-Query Boundary", "sql_injection", "Intermediate", "ORM query builders", ("orm", "sqlalchemy", "order by", "raw query"), ("ripgrep", "python3", "curl"), "CWE-89", "parameterize values and allowlist SQL identifiers strictly"),
        ("Server-Side PDF & Headless Browser Egress", "ssrf", "Advanced", "report-generation routes", ("pdf", "wkhtmltopdf", "weasyprint", "headless"), ("curl", "ripgrep", "mitmproxy"), "CWE-918", "block renderer local file access and private-CIDR egress"),
        ("Archive Extraction & Content-Disposition", "file_processing", "Intermediate", "upload/download pipelines", ("zip slip", "content-disposition", "nosniff", "tar"), ("file", "python3", "curl"), "RFC 6266", "canonicalize extraction paths and serve uploads as attachment"),
    ),
    "api_security": (
        ("OAuth2 PAR & Authorization Request Integrity", "federated_identity", "Advanced", "OAuth2 PAR flows", ("par", "request_uri", "oauth2", "rfc 9126"), ("curl", "mitmproxy", "jq"), "RFC 9126", "enforce PAR and bind all authorization params server-side"),
        ("OAuth2 DPoP Proof & Replay Prevention", "federated_identity", "Advanced", "DPoP HTTP proofs", ("dpop", "jkt", "htu", "htm", "rfc 9449"), ("python3", "jq", "mitmproxy"), "RFC 9449", "verify proof signatures, htu/htm, and replay jti caches"),
        ("OIDC Discovery, Nonce & Issuer Pinning", "federated_identity", "Intermediate", "OIDC metadata & ID tokens", ("oidc", "nonce", "openid-configuration", "jwks_uri"), ("curl", "jq", "openssl"), "OIDC Core 1.0", "pin HTTPS issuer origins and validate nonce/aud/azp"),
        ("SAML XML-DSig & C14N Canonicalization", "federated_identity", "Expert", "SAMLResponse XML", ("saml", "c14n", "xml-dsig", "inresponseto"), ("python3", "ripgrep", "cyberchef"), "OASIS SAML 2.0", "reject DTDs/comments and verify single signed DOM nodes"),
        ("JWE Nested Tokens & Key-Locator Pinning", "jwt", "Advanced", "JWE/JWS envelopes", ("jwe", "cty", "kid", "jku", "jwks"), ("python3", "jq", "openssl"), "RFC 7516", "pin algorithms, validate inner claims, and restrict key stores"),
        ("GraphQL Persisted Queries & Cost Scoring", "graphql", "Intermediate", "GraphQL gateway configs", ("persisted query", "complexity", "alias", "depth"), ("curl", "jq", "ripgrep"), "OWASP API4", "enforce persisted-query allowlists and depth/cost limits"),
        ("GraphQL Subscription & WebSocket Revocation", "websockets", "Advanced", "WS/graphql-ws streams", ("graphql-ws", "subscription", "wss", "origin"), ("playwright", "mitmproxy", "tshark"), "RFC 6455", "check Origin on upgrade and enforce periodic token checks"),
        ("Async Export Job & Polling Authorization", "authorization", "Intermediate", "202-Accepted job APIs", ("job_id", "export", "poll", "webhook", "tenant"), ("curl", "mitmproxy", "jq"), "OWASP API1", "verify tenant/owner permissions on status and download routes"),
        ("REST Idempotency & Optimistic Concurrency", "rest_api", "Intermediate", "mutation API headers", ("idempotency-key", "etag", "if-match", "409"), ("curl", "httpie", "python3"), "RFC 9110", "scope idempotency keys per principal and enforce ETags"),
        ("gRPC Streaming Interceptor & mTLS Binding", "rest_api", "Advanced", "gRPC/HTTP2 services", ("grpc", "mtls", "reflection", "deadline"), ("tshark", "openssl", "ripgrep"), "RFC 8705", "apply auth interceptors to streams and disable prod reflection"),
        ("OpenAPI 3.1 Schema Strictness & Errors", "rest_api", "Beginner", "OpenAPI specs & errors", ("openapi", "additionalproperties", "rfc 9457", "sunset"), ("jq", "openapi", "curl"), "RFC 9457", "reject undeclared fields and return safe problem+json errors"),
    ),
    "cryptography": (
        ("HKDF Domain Separation & Key-Schedule Review", "hashing", "Intermediate", "KDF derivations", ("hkdf", "salt", "info", "prk", "rfc 5869"), ("python3", "cryptography", "openssl"), "RFC 5869", "use HKDF with explicit unique context info labels"),
        ("AES-GCM-SIV & ChaCha20-Poly1305 AEAD", "block_ciphers", "Advanced", "AEAD wire envelopes", ("gcm-siv", "chacha20", "poly1305", "aad"), ("python3", "cryptography", "openssl"), "RFC 8452", "authenticate headers in AAD and maintain unique nonces"),
        ("RSA-OAEP / PSS Padding & Key Hygiene", "rsa", "Intermediate", "RSA PEM/DER keys", ("oaep", "pss", "mgf1", "rsa", "modulus"), ("openssl", "python3", "cryptography"), "RFC 8017", "use >=2048/3072-bit keys with OAEP-SHA256 and RSA-PSS"),
        ("ECDSA RFC 6979 & Low-S Canonicalization", "ecc", "Advanced", "ECDSA signature batches", ("ecdsa", "rfc 6979", "nonce", "low-s"), ("python3", "sagemath", "cryptography"), "RFC 6979", "enforce deterministic nonces and canonical low-S validation"),
        ("Ed25519 / X25519 Strict Point Validation", "ecc", "Advanced", "Curve25519 artifacts", ("ed25519", "x25519", "cofactor", "all-zero"), ("python3", "openssl", "cryptography"), "RFC 8032", "reject small-order points and all-zero DH secrets"),
        ("Lattice Basis Scaling & LLL Intuition", "lattices", "Expert", "modular linear bases", ("lll", "bkz", "lattice", "coppersmith", "hnp"), ("sagemath", "python3"), "CryptoHack", "maintain full nonce randomness and conservative parameters"),
        ("PRNG State Recovery & CSPRNG Migration", "prng", "Intermediate", "stream output logs", ("mt19937", "lcg", "lfsr", "seed", "csprng"), ("python3", "z3", "sagemath"), "NIST SP 800-90A", "use OS CSPRNGs (`secrets`, `getrandom`) exclusively"),
        ("Merkle Tree & Transparency-Log Proofs", "hashing", "Intermediate", "inclusion proof JSON", ("merkle", "leaf prefix", "rfc 9162", "audit proof"), ("python3", "openssl"), "RFC 9162", "domain-separate leaf (0x00) and internal (0x01) digests"),
        ("Verifiable Threshold Secret Sharing", "secret_sharing", "Advanced", "share sets & commitments", ("feldman", "vss", "shamir", "lagrange"), ("python3", "sympy", "sagemath"), "CryptoHack", "authenticate threshold shares with commitments over prime fields"),
        ("Pairing-Based BLS & Homomorphic Bounds", "asymmetric", "Expert", "BLS12-381 / Paillier", ("bls12-381", "paillier", "pop", "pairing"), ("sagemath", "python3"), "IRTF BLS Draft", "require proof-of-possession and ciphertext range validation"),
        ("Post-Quantum ML-KEM / ML-DSA Transition", "lattices", "Expert", "PQC key manifests", ("ml-kem", "ml-dsa", "fips 203", "hybrid"), ("openssl", "python3"), "FIPS 203/204", "adopt finalized FIPS PQC hybrids with strict size validation"),
    ),
    "reverse_engineering": (
        ("PE TLS Callbacks, IAT & Rich Header", "native_formats", "Intermediate", "PE32/PE32+ executables", ("pe", "tls callback", "iat", "rich header"), ("pefile", "ghidra", "strings"), "PE/COFF Spec", "inspect pre-entry callbacks and imports statically first"),
        ("Mach-O Multi-Arch Slices & Entitlements", "native_formats", "Intermediate", "Mach-O fat binaries", ("mach-o", "fat", "codesign", "entitlements"), ("file", "radare2", "strings"), "Mach-O Spec", "audit every architecture slice and LC_RPATH command"),
        ("Android APK, DEX & JNI Native Bridge", "mobile_re", "Intermediate", "APK/DEX bundles", ("apk", "dex", "smali", "jni", "manifest"), ("jadx", "apktool", "file"), "Android Dev Docs", "review exported components, Smali, and JNI `.so` libraries"),
        ("WebAssembly Section, WAT & Glue Audit", "bytecode", "Intermediate", "WASM modules & JS glue", ("wasm", "wat", "linear memory", "import"), ("file", "xxd", "python3"), "W3C WASM Spec", "inspect linear memory and host imports without trusting client checks"),
        ("Python .pyc Code-Object & Marshal Review", "bytecode", "Beginner", "compiled .pyc artifacts", ("pyc", "co_consts", "dis", "marshal"), ("python3", "file", "xxd"), "Python Internals", "check version magic headers read-only before bytecode inspection"),
        ("JVM .class Bootstrap & Constant-Pool Map", "bytecode", "Intermediate", "Java .class/.jar files", ("cafebabe", "javap", "invokedynamic", "jar"), ("jadx", "file", "strings"), "JVMS Spec", "trace invokedynamic bootstrap tables alongside decompilation"),
        ("Go pclntab & Rust Demangled Type Recovery", "native_formats", "Advanced", "Go/Rust stripped bins", ("gopclntab", "rustc", "vtable", "fat pointer"), ("readelf", "ghidra", "nm"), "System V ABI", "decode length-delimited slices and pclntab metadata cleanly"),
        (".NET MSIL Metadata & User-String Heaps", "bytecode", "Intermediate", "CLR PE assemblies", ("msil", "il", "clr", "#us", "metadata token"), ("file", "strings", "python3"), "ECMA-335", "parse metadata streams and IL opcodes statically first"),
        ("Firmware SquashFS, UBI & Device-Tree Map", "embedded", "Advanced", "embedded firmware blobs", ("squashfs", "ubi", "dtb", "u-boot"), ("binwalk", "file", "xxd"), "CTF101", "extract firmware read-only with symlink-containment guards"),
        ("Control-Flow Flattening & Opaque Predicates", "obfuscation", "Expert", "obfuscated functions", ("cff", "ollvm", "dispatcher", "opaque"), ("ghidra", "capstone", "angr"), "pwn.college", "track dispatcher state transitions to simplify control flow"),
        ("Custom VM Opcode & Handler Table Lift", "obfuscation", "Expert", "bytecode VM binaries", ("vm", "opcode", "handler", "fetch-decode"), ("ghidra", "capstone", "z3", "python3"), "pwn.college", "document exact operand widths and lift handlers systematically"),
    ),
    "binary_analysis": (
        ("Full RELRO, PIE, NX & SSP Verification", "linux_hardening", "Beginner", "ELF security metadata", ("relro", "pie", "nx", "canary", "fortify"), ("checksec", "readelf"), "ELF Hardening", "compile with Full RELRO, PIE, NX, SSP, and FORTIFY"),
        ("glibc Heap Allocator & Lifetime Audit", "memory_safety", "Expert", "allocator call paths", ("tcache", "malloc", "uaf", "double free"), ("gdb", "gef", "pwndbg", "ripgrep"), "CWE-416", "null dangling pointers and run ASan/hwASan continuously"),
        ("Integer Width, Signedness & Size Overflow", "memory_safety", "Intermediate", "arithmetic alloc checks", ("int overflow", "size_t", "signedness", "calloc"), ("ripgrep", "objdump", "ghidra"), "CWE-190", "use checked arithmetic helpers and unsigned sizing types"),
        ("Format-String Literal & Compiler Warnings", "memory_safety", "Intermediate", "print/log call sites", ("printf", "syslog", "wformat", "format string"), ("ripgrep", "objdump", "readelf"), "CWE-134", "enforce constant format literals and `-Wformat-security`"),
        ("Off-by-One & Slice Boundary Inspection", "memory_safety", "Intermediate", "loop/string handlers", ("off-by-one", "null terminator", "memcpy", "bounds"), ("ripgrep", "gdb", "objdump"), "CWE-125", "prefer bounded length-aware spans over raw pointers"),
        ("Seccomp-BPF Audit & AUDIT_ARCH Checks", "sandboxing", "Advanced", "BPF filter programs", ("seccomp", "bpf", "audit_arch", "prctl"), ("python3", "strace", "readelf"), "Linux Seccomp", "check architecture first and default-deny unneeded syscalls"),
        ("Capability Drop & Setuid Ordering Review", "linux_hardening", "Intermediate", "privileged helper bins", ("setuid", "cap_", "no_new_privs", "groups"), ("file", "readelf", "python3"), "Capabilities(7)", "clear supplementary groups, GID, UID in strict order"),
        ("RPATH, RUNPATH & Loader Search Hygiene", "binary_internals", "Intermediate", "ELF dynamic tables", ("rpath", "runpath", "ld_preload", "$origin"), ("readelf", "checksec", "file"), "ld.so(8)", "remove writable loader paths and audit shared libraries"),
        ("Core-Dump Signal & Build-ID Verification", "crash_analysis", "Intermediate", "core dumps + debuginfo", ("core dump", "sigsegv", "build-id", "backtrace"), ("gdb", "readelf", "file"), "GDB Manual", "confirm exact binary/libc build-ID parity before triage"),
        ("Sanitizer Fuzzing Harness & Corpus QA", "fuzzing", "Advanced", "AFL++/LibFuzzer targets", ("afl++", "libfuzzer", "asan", "ubsan"), ("python3", "objdump", "ripgrep"), "OSS-Fuzz Guide", "run deterministic sanitizer harnesses in continuous CI"),
        ("Kernel/eBPF Verifier & User-Copy Safety", "kernel_analysis", "Expert", "LKM/eBPF source code", ("ebpf", "copy_from_user", "ioctl", "kasan"), ("ripgrep", "readelf"), "Linux Kernel Docs", "bound copy sizes and validate with KASAN/KMSAN"),
    ),
    "digital_forensics": (
        ("Volatility 3 Process, Handle & Net Triage", "memory_forensics", "Advanced", "RAM captures (.raw/.dmp)", ("volatility", "psscan", "netscan", "cmdline"), ("vol", "yara", "strings"), "Volatility 3 Docs", "collect volatile dumps early and cross-check kernel lists"),
        ("NTFS MFT, $UsnJrnl & ADS Timeline", "disk_forensics", "Advanced", "NTFS images/artifacts", ("ntfs", "mft", "$si", "$fn", "ads"), ("fls", "mmls", "strings"), "NTFS Forensics", "compare $SI vs $FN timestamps to flag timestomping"),
        ("EXT4 Journal, Orphan & Extent Analysis", "disk_forensics", "Intermediate", "ext4 partition images", ("ext4", "jbd2", "inode", "extent"), ("fls", "mmls", "file"), "EXT4 Layout", "preserve raw images read-only and review journal entries"),
        ("SQLite WAL, SHM & Freelist Recovery", "artifact_forensics", "Intermediate", "SQLite DB companions", ("sqlite", "wal", "shm", "freelist"), ("sqlite3", "file", "strings"), "SQLite Format", "open DB bundles read-only via immutable URI flags"),
        ("Git Object Graph, Reflog & Packfile Scan", "artifact_forensics", "Intermediate", ".git directory trees", ("git", "reflog", "dangling", "packfile"), ("python3", "ripgrep", "file"), "Git Internals", "scan full history and rotate any leaked repository secret"),
        ("Windows EVTX Event & Correlation Review", "windows_forensics", "Intermediate", ".evtx event archives", ("evtx", "4624", "4688", "sysmon", "event log"), ("python3", "jq", "strings"), "Windows Eventing", "stream immutable EVTX logs off-host continuously"),
        ("Windows Registry Persistence & Amcache", "windows_forensics", "Intermediate", "offline registry hives", ("registry", "run key", "amcache", "shimcache"), ("python3", "strings", "file"), "DFIR Registry", "monitor persistence keys and verify LastWrite times"),
        ("Browser History, LevelDB & Cookie Epochs", "artifact_forensics", "Beginner", "browser profile folders", ("history", "webkit", "leveldb", "cookies"), ("sqlite3", "jq", "python3"), "DFIR Browser", "normalize WebKit/Unix/Cocoa epochs to UTC ISO-8601"),
        ("PDF Incremental Revisions & Stream Decode", "document_forensics", "Intermediate", "PDF files (.pdf)", ("pdf", "%%eof", "xref", "flatedecode"), ("pdf-parser", "file", "strings"), "ISO 32000-2", "flatten redactions cleanly and strip old PDF revisions"),
        ("OOXML / OLE2 Static Macro Inspection", "document_forensics", "Intermediate", "Office docs (.docx/.doc)", ("ooxml", "ole2", "vba", "_rels", "oletools"), ("oletools", "file", "python3"), "ECMA-376", "disable untrusted macros and inspect streams statically"),
        ("macOS Plist, Quarantine & Unified Logs", "macos_forensics", "Intermediate", "macOS host artifacts", ("plist", "quarantine", "cocoa", "fsevents"), ("file", "sqlite3", "python3"), "Apple Dev Docs", "convert Cocoa 2001 epochs and verify codesign/xattrs"),
    ),
    "steganography": (
        ("Audio FFT Spectrogram & Nyquist Analysis", "audio_stego", "Intermediate", "WAV/FLAC audio waveforms", ("spectrogram", "fft", "nyquist", "window"), ("audacity", "ffmpeg", "python3"), "DSP Basics", "remux audio cleanly rejecting ultrasonic/hidden bands"),
        ("Stereo Difference (L-R) & Phase Channel", "audio_stego", "Intermediate", "multi-channel audio", ("stereo", "l-r", "phase", "pcm"), ("audacity", "ffmpeg", "python3"), "DSP Basics", "inspect L, R, and L-R separately before mono fold-down"),
        ("DTMF, Morse, SSTV & FSK Tone Decoding", "audio_stego", "Beginner", "tonal radio/audio clips", ("dtmf", "morse", "sstv", "fsk"), ("audacity", "ffmpeg", "python3"), "ITU-T Q.23", "measure exact frequency/duration pairs numerically"),
        ("PNG Ancillary Chunk & CRC Anomaly Check", "image_stego", "Beginner", "PNG images (.png)", ("png", "ihdr", "text", "ztxt", "crc32"), ("exiftool", "file", "python3"), "ISO/IEC 15948", "strip non-critical ancillary chunks on image ingest"),
        ("JPEG APPn, DQT & Trailing-EOF Inspection", "image_stego", "Beginner", "JPEG images (.jpg)", ("jpeg", "app1", "dqt", "exif", "ffd9"), ("exiftool", "file", "xxd"), "ISO/IEC 10918-1", "re-encode untrusted JPEGs dropping trailing overlays"),
        ("BMP Row-Padding & Palette-Index Review", "image_stego", "Intermediate", "BMP/indexed images", ("bmp", "plte", "palette", "stride"), ("file", "magick", "python3"), "BMP/PNG Specs", "canonicalize palettes and strip row-padding slack"),
        ("GIF Frame Delays, GCE & Disposal Blocks", "image_stego", "Intermediate", "animated GIF files", ("gif", "gce", "delay", "disposal"), ("exiftool", "magick", "python3"), "GIF89a Spec", "inspect individual frames and normalize animation headers"),
        ("WebP, AVIF & ISOBMFF Box-Tree Analysis", "image_stego", "Intermediate", "modern image containers", ("webp", "avif", "heif", "isobmff"), ("exiftool", "file", "xxd"), "ISO/IEC 14496-12", "parse RIFF/ISOBMFF box hierarchies strictly against specs"),
        ("Unicode Zero-Width, Tag & Confusable Scan", "text_stego", "Beginner", "UTF-8 text documents", ("zwsp", "unicode tag", "homoglyph", "bidi"), ("python3", "xxd"), "Unicode TR36/39", "normalize Unicode and strip invisible control codepoints"),
        ("MP4/MKV Subtitles, Chapters & Attachments", "media_stego", "Intermediate", "video container files", ("mp4", "mkv", "ebml", "subtitle", "track"), ("ffmpeg", "exiftool", "file"), "Matroska Spec", "remux video allowing only explicitly approved streams"),
        ("Container Polyglot & Compression Overlays", "file_stego", "Advanced", "dual-format binaries", ("polyglot", "overlay", "concat", "offset"), ("binwalk", "file", "xxd", "python3"), "CTF101", "validate exact single-format EOF bounds rejecting overlays"),
    ),
    "network_forensics": (
        ("DNS Query Entropy, TXT & CNAME Triage", "dns", "Intermediate", "DNS packet captures", ("dns", "txt", "cname", "nxdomain", "tunnel"), ("tshark", "scapy", "python3"), "RFC 1035", "monitor high-entropy labels and unusual DNS record types"),
        ("DoH / DoT Encrypted DNS Flow Review", "dns", "Advanced", "encrypted DNS captures", ("doh", "dot", "853", "dns-message"), ("tshark", "wireshark"), "RFC 8484", "restrict egress to approved DNS resolvers and log metadata"),
        ("TLS ClientHello SNI, ALPN & Cert Audit", "encrypted_protocols", "Intermediate", "TLS handshake pcaps", ("tls", "sni", "alpn", "ja3", "x509"), ("tshark", "wireshark", "openssl"), "RFC 8446", "enforce TLS 1.3 and verify SANs/alpn policy cleanly"),
        ("SMB2/3 Dialect, Share & File Extraction", "enterprise_protocols", "Advanced", "SMB network captures", ("smb", "smb2", "tree connect", "ntlm"), ("tshark", "wireshark"), "MS-SMB2", "disable SMB1 and enforce signing/encryption"),
        ("HTTP/1.1 Chunked & Multipart Carving", "application", "Intermediate", "HTTP stream captures", ("http", "chunked", "multipart", "gzip"), ("tshark", "python3", "wireshark"), "RFC 9112", "decompress decoded streams cleanly before hashing"),
        ("FTP / TFTP / Telnet Stream Reconstruction", "application", "Beginner", "cleartext protocol pcaps", ("ftp", "pasv", "tftp", "telnet"), ("tshark", "wireshark", "scapy"), "RFC 959", "retire cleartext file transfers in favor of SFTP/HTTPS"),
        ("SMTP / IMAP / POP3 MIME Attachment Triage", "email", "Intermediate", "mail traffic captures", ("smtp", "imap", "starttls", "mime"), ("tshark", "python3", "wireshark"), "RFC 5321", "enforce verified TLS across all mail submission/relay hops"),
        ("ICMP Sequence & Covert Payload Analysis", "covert", "Intermediate", "ICMP echo traces", ("icmp", "echo", "seq", "payload"), ("tshark", "scapy", "python3"), "RFC 792", "baseline ICMP echo payload sizes and sequence rates"),
        ("ARP/DHCP LAN Identity & Conflict Review", "protocol_analysis", "Intermediate", "broadcast LAN captures", ("arp", "dhcp", "gratuitous", "mac"), ("tshark", "wireshark", "scapy"), "RFC 826", "enable Dynamic ARP Inspection and DHCP snooping"),
        ("USB HID & BLE GATT Attribute Decoding", "wireless", "Advanced", "USB/BLE captures", ("usbhid", "urb", "ble", "gatt", "mqtt"), ("tshark", "python3", "scapy"), "USB HID Spec", "restrict untrusted HID devices and encrypt BLE/IoT links"),
        ("802.11 Beacon, EAPOL & Zeek Correlation", "incident_response", "Advanced", "Wi-Fi + Zeek logs", ("802.11", "eapol", "zeek", "conn.log"), ("tshark", "jq", "python3"), "IEEE 802.11", "deploy WPA3-SAE/PMF and correlate UID flow logs"),
    ),
    "osint": (
        ("Passive DNS, SPF, DKIM & DMARC Audit", "domain_intel", "Beginner", "domain record sets", ("spf", "dkim", "dmarc", "caa", "dns"), ("python3", "jq", "curl"), "RFC 7489", "enforce strict SPF/DKIM/DMARC and CAA policies"),
        ("Certificate Transparency & Host History", "domain_intel", "Beginner", "CT log JSON feeds", ("crt.sh", "ct log", "san", "rfc 6962"), ("jq", "curl", "python3"), "RFC 6962", "prune stale hostnames and monitor CT registrations"),
        ("RDAP, ASN & IP Allocation Mapping", "domain_intel", "Beginner", "RDAP/BGP datasets", ("rdap", "asn", "bgp", "cidr"), ("jq", "curl", "python3"), "RFC 9083", "maintain verified public asset ownership inventories"),
        ("Wayback Snapshot & Exposure Diffing", "domain_intel", "Beginner", "archived web snapshots", ("wayback", "cdx", "snapshot", "robots"), ("curl", "jq", "python3"), "OSINT Standards", "rotate secrets found in historical public archives"),
        ("Git Commit History & Registry Metadata", "code_intel", "Intermediate", "public VCS/package data", ("git log", "pypi", "npm", "maintainer"), ("ripgrep", "jq", "python3"), "OpenSSF Guide", "use noreply emails, 2FA, and pre-commit secret scans"),
        ("EXIF, GPS & Video Keyframe Verification", "media_intel", "Beginner", "public media bundles", ("exif", "gps", "keyframe", "xmp"), ("exiftool", "ffmpeg", "magick"), "EXIF 2.32", "strip sensitive location/camera tags before publishing"),
        ("Geolocation Landmark & Shadow Triangulation", "geoint", "Intermediate", "open imagery & maps", ("geoint", "azimuth", "shadow", "landmark"), ("exiftool", "python3"), "OSINT Standards", "confirm >=3 independent spatial anchors before claiming"),
        ("Open Maritime/Aviation Beacon Correlation", "geoint", "Intermediate", "ADS-B/AIS CSV logs", ("ads-b", "icao", "mmsi", "ais"), ("jq", "python3"), "ITU-R M.1371", "corroborate receiver feeds against timestamp continuity"),
        ("Corporate Registry & Public Filing Links", "financial_intel", "Intermediate", "open registry JSON/PDF", ("lei", "edgar", "filing", "subsidiary"), ("jq", "pdf-parser", "python3"), "Open Data", "match canonical legal IDs rather than fuzzy name strings"),
        ("Handle Disambiguation & Breach Hygiene", "identity_intel", "Beginner", "public identity matrix", ("handle", "alias", "k-anonymity", "mfa"), ("jq", "python3"), "NIST SP 800-63B", "require multi-attribute corroboration and k-anonymous checks"),
        ("Evidence Provenance & GeoJSON Sanity", "analysis_hygiene", "Beginner", "evidence ledgers", ("provenance", "geojson", "confidence", "utc"), ("jq", "python3"), "RFC 7946", "record SHA-256, UTC dates, URLs, and confidence labels"),
    ),
    "ai_security": (
        ("Direct Prompt-Injection Defense Audit", "prompt_security", "Beginner", "prompt template specs", ("prompt injection", "delimiter", "override"), ("python3", "ripgrep", "jq"), "OWASP LLM01", "enforce authorization deterministically outside the LLM"),
        ("Indirect RAG Document Injection Review", "prompt_security", "Intermediate", "RAG ingestion layers", ("rag", "indirect", "chunk", "hidden text"), ("python3", "ripgrep", "jq"), "OWASP LLM01", "sanitize retrieved chunks and isolate untrusted sources"),
        ("Multilingual & Encoded Input Normalization", "prompt_security", "Intermediate", "pre-filter pipelines", ("unicode", "base64", "multilingual", "normalize"), ("python3", "ripgrep"), "OWASP LLM01", "normalize inputs and apply deterministic post-checks"),
        ("System-Prompt Confidentiality Assumptions", "prompt_security", "Beginner", "prompt config stores", ("system prompt", "leak", "secret", "config"), ("ripgrep", "python3"), "OWASP LLM07", "never embed API keys or secrets inside system prompts"),
        ("RAG Pre-Retrieval ACL & Tenant Scoping", "rag_security", "Advanced", "vector DB queries", ("vector db", "tenant", "acl", "embedding"), ("python3", "ripgrep", "jq"), "OWASP LLM08", "apply mandatory caller ACL filters prior to retrieval"),
        ("MCP Tool-Schema & Argument Allowlisting", "agent_security", "Advanced", "MCP server manifests", ("mcp", "tool call", "json schema", "argv"), ("jq", "ripgrep", "python3"), "OWASP LLM06", "validate strict schemas and forbid raw shell arguments"),
        ("Agent Approval Gates & Agency Bounds", "agent_security", "Intermediate", "agent workflow configs", ("human-in-the-loop", "approval", "agency"), ("ripgrep", "python3"), "OWASP LLM06", "gate destructive or external actions on user approval"),
        ("LLM Output XSS, SQL & SSRF Sink Audit", "output_security", "Intermediate", "downstream consumers", ("output handling", "markdown", "sql", "ssrf"), ("playwright", "ripgrep", "curl"), "OWASP LLM05", "encode/parameterize all LLM output per destination sink"),
        ("Safetensors & Model Supply-Chain Checks", "model_security", "Intermediate", "checkpoint manifests", ("safetensors", "pickle", "torch.load", "sbom"), ("file", "python3", "yara"), "OWASP LLM03", "standardize on safetensors and pinned SHA-256 digests"),
        ("Training Poisoning & PII Memorization", "ml_privacy", "Advanced", "dataset & eval suites", ("poisoning", "memorization", "canary", "pii"), ("python3", "jq"), "OWASP LLM02/04", "scrub PII pre-training and test canary extraction rates"),
        ("Token Budgets, Loop Caps & Eval Integrity", "availability_ai", "Intermediate", "gateway & eval configs", ("token limit", "loop", "benchmark", "drift"), ("python3", "jq", "curl"), "OWASP LLM10", "cap recursion/token budgets and isolate held-out evals"),
    ),
    "cloud_security": (
        ("IAM Wildcard, Condition & Boundary Review", "iam", "Beginner", "IAM policy exports", ("iam", "wildcard", "condition", "boundary"), ("jq", "python3", "ripgrep"), "CIS Cloud", "enforce least-privilege policies with condition constraints"),
        ("Cross-Account AssumeRole & ExternalId", "iam", "Intermediate", "trust policy JSON", ("assumerole", "externalid", "confused deputy"), ("jq", "python3"), "AWS IAM Guide", "require ExternalId and exact Principal ARNs on trusts"),
        ("OIDC Workload Federation Claim Pinning", "iam", "Advanced", "OIDC federation rules", ("oidc", "sub", "aud", "sts", "github actions"), ("jq", "python3", "openssl"), "RFC 8693", "pin exact repository, ref, and audience claims"),
        ("Object Storage ACL & Public-Access Audit", "storage", "Beginner", "S3/GCS/Blob configs", ("s3", "gcs", "blob", "acl", "public access"), ("jq", "curl", "python3"), "CIS Storage", "enable Block Public Access and enforce TLS-only access"),
        ("IMDSv2 Token & Hop-Limit Enforcement", "compute", "Intermediate", "compute metadata config", ("imds", "imdsv2", "169.254.169.254", "hop"), ("curl", "jq", "ripgrep"), "CIS Compute", "mandate IMDSv2 session tokens with hop-limit=1"),
        ("KMS Key Separation & Secret Rotation", "crypto_cloud", "Intermediate", "KMS/vault configs", ("kms", "cmk", "rotation", "secrets manager"), ("jq", "python3"), "NIST SP 800-57", "separate key admins from users and rotate automatically"),
        ("Terraform State & Plan Secret Isolation", "iac", "Intermediate", ".tf / .tfstate artifacts", ("terraform", "tfstate", "sensitive", "plan"), ("jq", "ripgrep", "python3"), "CIS IaC", "store remote state encrypted with strict IAM locking"),
        ("VPC IPv4/IPv6 Rules & Endpoint Policies", "network_cloud", "Beginner", "security-group JSON", ("security group", "nacl", "ipv6", "privatelink"), ("jq", "ripgrep"), "CIS Network", "restrict ingress/egress across both IPv4 and IPv6 CIDRs"),
        ("Multi-Region Audit Trails & Immutability", "logging_cloud", "Beginner", "logging trail configs", ("cloudtrail", "immutable", "validation", "log"), ("jq", "python3"), "CIS Logging", "enable encrypted multi-region logs shipped off-account"),
        ("Snapshots, Managed DBs & Serverless Roles", "storage", "Intermediate", "backup/RDS/Lambda cfg", ("snapshot", "rds", "lambda", "execution role"), ("jq", "ripgrep"), "CIS Database", "encrypt backups, disable public DBs, isolate function roles"),
        ("Org SCP Guardrails & Dangling DNS Hygiene", "governance", "Advanced", "SCP & Route53 exports", ("scp", "guardrail", "cname", "dangling"), ("jq", "python3"), "CWE-350", "apply org-level deny rails and automate DNS cleanup"),
    ),
    "container_security": (
        ("Dockerfile Non-Root & Multi-Stage Review", "dockerfile", "Beginner", "Dockerfiles & contexts", ("dockerfile", "user", "multi-stage", ".dockerignore"), ("ripgrep", "file"), "CIS Docker", "run non-root with minimal multi-stage images"),
        ("OCI Layer, Whiteout & Build-Secret Audit", "image_analysis", "Intermediate", "OCI image tarballs", ("oci", "layer", "whiteout", ".wh."), ("file", "jq", "python3"), "OCI Spec", "use BuildKit secret mounts and scan every layer"),
        ("SBOM Completeness & Cosign Verification", "supply_chain", "Intermediate", "SPDX/CycloneDX/Cosign", ("sbom", "spdx", "cyclonedx", "cosign", "slsa"), ("jq", "openssl", "python3"), "SLSA Framework", "enforce digest-pinned signed images and SBOM gates"),
        ("Capabilities Drop & No-New-Privileges", "runtime_hardening", "Intermediate", "securityContext specs", ("cap_drop", "no_new_privileges", "seccomp"), ("jq", "ripgrep"), "CIS Kubernetes", "drop ALL caps and forbid privilege escalation"),
        ("Seccomp, AppArmor & Read-Only Rootfs", "runtime_hardening", "Advanced", "runtime profiles & YAML", ("apparmor", "readonlyrootfilesystem", "pids"), ("jq", "python3"), "Kubernetes Docs", "use RuntimeDefault seccomp, RO rootfs, and PID caps"),
        ("Docker Socket & Host Namespace Isolation", "isolation", "Intermediate", "compose / Pod specs", ("docker.sock", "hostpath", "hostnetwork"), ("ripgrep", "jq"), "CWE-250", "ban host sockets and privileged host mounts"),
        ("Kubernetes RBAC Verbs & Escalation Paths", "kubernetes", "Intermediate", "Role/ClusterRole YAML", ("rbac", "clusterrole", "bind", "impersonate"), ("jq", "ripgrep", "python3"), "CIS Kubernetes", "scope minimal verbs per namespace without wildcards"),
        ("ServiceAccount Token Automount Hardening", "kubernetes", "Beginner", "Pod/SA YAML specs", ("serviceaccount", "automount", "projected"), ("jq", "ripgrep"), "K8s Hardening", "disable automounting and project short-TTL tokens"),
        ("Pod Security Admission (Restricted) Audit", "kubernetes", "Intermediate", "Namespace labels", ("psa", "restricted", "baseline", "enforce"), ("jq", "ripgrep"), "K8s PSA Docs", "enforce Restricted Pod Security admission policies"),
        ("NetworkPolicy Default-Deny Egress/Ingress", "kubernetes", "Intermediate", "NetworkPolicy YAML", ("networkpolicy", "egress", "ingress", "selector"), ("jq", "ripgrep"), "CIS Kubernetes", "apply default-deny ingress/egress with explicit rules"),
        ("CI Runner, Helm & MicroVM Sandboxing", "supply_chain", "Advanced", "CI/Helm/runtimeClass", ("helm", "runner", "pull_request_target", "gvisor"), ("ripgrep", "jq", "python3"), "OpenSSF Guide", "use ephemeral CI runners and sandbox hostile workloads"),
    ),
    "programming": (
        ("Dynamic Programming & State Transitions", "algorithms", "Intermediate", "recurrence specifications", ("dp", "memoization", "tabulation", "knapsack"), ("python3",), "CP-Algorithms", "define exact base cases and verify small-N brute-force"),
        ("Graph Traversal, Shortest Path & DSU/MST", "graphs", "Beginner", "graph edge inputs", ("bfs", "dijkstra", "dsu", "mst", "toposort"), ("python3",), "CP-Algorithms", "match graph algorithms to weight and cycle invariants"),
        ("Fenwick, Segment Tree & Lazy Propagation", "data_structures", "Advanced", "range-query problems", ("fenwick", "segment tree", "lazy", "range"), ("python3",), "CP-Algorithms", "standardize 0/1 indexing and compare naive slice sums"),
        ("Trie, KMP & Double Rolling-Hash Matching", "strings", "Intermediate", "pattern-search inputs", ("kmp", "trie", "rabin-karp", "aho"), ("python3",), "CP-Algorithms", "verify hash matches directly against raw substrings"),
        ("Bitmask, Gray Code & Binary-Search Bounds", "bit_ops", "Beginner", "monotonic/bit inputs", ("bitmask", "gray code", "binary search", "bisect"), ("python3",), "CTF101", "assert loop termination invariants and bit widths"),
        ("Safe Recursive-Descent & AST Parsing", "parsing", "Intermediate", "grammar specifications", ("ast", "lexer", "parser", "shunting yard"), ("python3",), "Python AST Docs", "never substitute `eval()` for explicit bounded parsers"),
        ("Regex ReDoS & Anchored Fullmatch Audit", "strings", "Intermediate", "regex rule catalogs", ("regex", "redos", "backtracking", "fullmatch"), ("python3", "ripgrep"), "CWE-1333", "avoid nested quantifiers and enforce timeouts"),
        ("Streaming Struct, TLV & Varint Decoding", "parsing", "Beginner", "binary frame payloads", ("struct.unpack", "tlv", "varint", "endian"), ("python3", "xxd"), "Python struct", "check buffer bounds prior to fixed/TLV unpacking"),
        ("Symbolic Z3 & Backtracking Constraint Solve", "algorithms", "Advanced", "CSP/SMT constraint sets", ("z3", "smt", "bitvec", "backtracking"), ("z3", "python3"), "Z3 Guide", "validate model uniqueness and re-check raw constraints"),
        ("Esolang Bounded Interpreter & Matrix Pow", "esolangs", "Intermediate", "esolang/recurrence specs", ("brainfuck", "whitespace", "matrix pow", "tape"), ("python3", "sympy"), "Esolangs Wiki", "enforce instruction/memory caps inside pure interpreters"),
        ("Safe Subprocess & Canonical JSON/CSV", "systems_prog", "Beginner", "CLI/data scripts", ("subprocess", "shell=false", "rfc 8785", "csv"), ("python3", "jq", "ripgrep"), "CWE-78", "use argv lists with `shell=False` and canonical encodings"),
    ),
    "mathematics": (
        ("Extended GCD, Bezout & Modular Inverse", "number_theory", "Beginner", "linear congruences", ("xgcd", "bezout", "modinv", "coprime"), ("python3", "sympy"), "CryptoHack", "confirm gcd == 1 explicitly before inverting mod m"),
        ("CRT & Non-Coprime Congruence Systems", "number_theory", "Intermediate", "simultaneous residues", ("crt", "garner", "remainder", "modulus"), ("python3", "sympy", "sagemath"), "CryptoHack", "check pairwise gcd compatibility before combining"),
        ("Totient, Carmichael & Group Order Bounds", "number_theory", "Beginner", "multiplicative groups", ("totient", "phi", "carmichael", "order"), ("python3", "sympy"), "CryptoHack", "verify coprimality and prime-power decompositions"),
        ("Quadratic Residues & Tonelli-Shanks Roots", "number_theory", "Intermediate", "modular square roots", ("legendre", "jacobi", "tonelli-shanks"), ("python3", "sympy", "sagemath"), "CryptoHack", "check Legendre symbol and verify root^2 mod p"),
        ("Miller-Rabin & Lucas Primality Hygiene", "number_theory", "Intermediate", "large prime candidates", ("miller-rabin", "lucas", "pseudoprime"), ("python3", "sympy", "openssl"), "FIPS 186-5", "use multi-round randomized Miller-Rabin checks"),
        ("Continued Fractions & Convergent Bounds", "analysis", "Advanced", "ratio approximations", ("continued fraction", "convergent", "wiener"), ("python3", "sympy", "sagemath"), "CryptoHack", "compute exact integer convergents without floats"),
        ("Polynomial GCD, Roots & Hensel Lifting", "abstract_algebra", "Advanced", "polynomial rings mod p^k", ("hensel", "polynomial gcd", "zmod", "roots"), ("sagemath", "sympy", "python3"), "CryptoHack", "verify nonzero derivative mod p before lifting"),
        ("GF(2) XOR Elimination & Modular Matrices", "linear_algebra", "Intermediate", "binary/mod matrix sets", ("gf(2)", "gaussian", "determinant", "hill"), ("python3", "sagemath", "sympy"), "CryptoHack", "use exact integer/bitmask elimination exclusively"),
        ("Lattice LLL/BKZ & Gaussian Heuristic", "lattices", "Expert", "weighted integer bases", ("lll", "bkz", "gaussian heuristic", "svp"), ("sagemath", "python3"), "CryptoHack", "balance basis weights carefully and verify residuals"),
        ("Elliptic-Curve Group Law & Order Counting", "ecc_math", "Advanced", "Weierstrass curves", ("weierstrass", "hasse", "schoof", "discriminant"), ("sagemath", "python3"), "RFC 6090", "verify curve smoothness and point membership always"),
        ("Reed-Solomon, Walsh & Exact Geometry", "coding_theory", "Advanced", "ECC codes & polygons", ("reed-solomon", "syndrome", "walsh", "convex hull"), ("python3", "sagemath", "sympy"), "CTF101", "use exact Galois/integer arithmetic throughout"),
    ),
    "miscellaneous": (
        ("Nested Archive & Compression Bomb Triage", "file_triage", "Beginner", "nested archive files", ("zip bomb", "gzip", "xz", "7z", "ratio"), ("file", "python3", "binwalk"), "CWE-409", "enforce expansion ratio, depth, and byte caps"),
        ("QR, DataMatrix & Aztec Barcode Recovery", "media_misc", "Beginner", "2D barcode imagery", ("qr code", "datamatrix", "aztec", "quiet zone"), ("magick", "python3", "file"), "ISO/IEC 18004", "normalize polarity and quiet zones before decode"),
        ("Unicode Normalization & Epoch Alignment", "data_misc", "Beginner", "UTF-8/timestamp logs", ("nfc", "nfkc", "mojibake", "epoch", "rfc 3339"), ("python3", "jq", "xxd"), "RFC 3339", "normalize UTF-8 and convert timestamps to UTC ISO-8601"),
        ("Sparse Files, Hardlinks, ACLs & Xattrs", "linux_misc", "Beginner", "directory artifacts", ("sparse", "xattr", "getfacl", "lsattr"), ("file", "python3", "ripgrep"), "POSIX.1-2017", "inspect lstat/ACLs/xattrs before reading large files"),
        ("SDR IQ, UART, SPI, I2C & CAN Decoding", "hardware_rf", "Advanced", "RF/logic/CAN captures", ("sdr", "uart", "spi", "i2c", "can bus"), ("python3", "jq", "xxd"), "ISO 11898", "verify sample rate, dtype, and bit period numerically"),
        ("Font CMap, Ligature & 3D Mesh Inspection", "document_misc", "Intermediate", "TTF/WOFF & OBJ/STL", ("ttf", "cmap", "obj", "stl", "ply"), ("file", "python3", "strings"), "OpenType Spec", "compare raw glyph maps and cross-sectional slices"),
        ("Safe YAML/TOML/JSON Config Auditing", "data_misc", "Beginner", "structured config files", ("yaml", "toml", "safe_load", "anchor"), ("jq", "python3", "ripgrep"), "CWE-502", "use safe loaders and cap alias expansion strictly"),
        ("Logic, Nonogram & Regex Crossword SAT", "puzzles", "Intermediate", "declarative puzzles", ("sudoku", "nonogram", "regex crossword", "sat"), ("z3", "python3"), "Z3 Guide", "anchor fullmatch regexes and verify uniqueness"),
        ("Multi-Stage Evidence Correlation DAG", "workflow", "Intermediate", "cross-domain artifacts", ("dag", "correlation", "handoff", "provenance"), ("python3", "jq"), "CTF101", "track explicit evidence edges across every stage"),
        ("Independent Verification & Anti-Decoy", "workflow", "Beginner", "candidate observations", ("decoy", "false positive", "sha256", "recheck"), ("xxd", "python3", "ripgrep"), "CTF101", "require second-method verification rejecting examples"),
        ("Post-Solve Defensive Writeup Synthesis", "workflow", "Beginner", "verified lab notes", ("writeup", "root cause", "hardening", "lesson"), ("python3",), "OWASP ASVS", "document root cause, mitigation, and clean repro steps"),
    ),
}


def _generate_expansion_methodologies(per_spec: int = 53) -> dict[str, list[MethodologyRow]]:
    out: dict[str, list[MethodologyRow]] = {}
    for spec, topics in _TOPICS.items():
        rows: list[MethodologyRow] = []
        for label, subtopic, base_diff, artifact, clues, tools, ref, defense in topics:
            for w_suffix, d_shift, obj_tpl, s1, s2, s3, s4, h1, h2, obs_tpl, chk_tpl in _WORKFLOWS:
                if len(rows) >= per_spec:
                    break
                fmt = {
                    "label": label,
                    "artifact": artifact,
                    "ref": ref,
                    "defense": defense,
                }
                title = f"{label} — {w_suffix}"
                diff = _shift(base_diff, d_shift)
                objective = obj_tpl.format(**fmt)
                steps = (s1.format(**fmt), s2.format(**fmt), s3.format(**fmt), s4.format(**fmt))
                hints = (h1.format(**fmt), h2.format(**fmt))
                expected = (obs_tpl.format(**fmt),)
                checks = (chk_tpl.format(**fmt),)
                tag = w_suffix.split()[0].lower().strip(",:&")
                trigger = tuple(dict.fromkeys((*clues, subtopic.replace("_", " "), tag)))
                lesson = f"For {label} ({ref}), {defense}."
                rows.append((title, subtopic, diff, objective, trigger, steps, hints, expected, checks, tools, lesson))
            if len(rows) >= per_spec:
                break
        out[spec] = rows
    return out


EXPANSION_METHODOLOGIES: dict[str, list[MethodologyRow]] = _generate_expansion_methodologies(per_spec=53)

# 30 new playbooks (PB-31..PB-60) covering deeper domain workflows.
# Schema matches `_PLAYBOOK_DEFS`:
# (title, spec, subtopic, triggers, phases, mth_ids, defense, sources)
EXPANSION_PLAYBOOKS: list[
    tuple[str, str, str, tuple[str, ...], tuple[str, ...], tuple[str, ...], str, tuple[str, ...]]
] = [
    ("HTTP/2 Smuggling & Framing Analysis Playbook", "web_security", "http2_framing",
     ("http2", "h2c", "smuggling", "pseudo-header", ":authority", "downgrade"),
     ("Inspect HTTP/2 ALPN & proxy topology", "Audit `:authority` vs `Host` and pseudo-header order", "Check HTTP/2-to-HTTP/1.1 downgrade framing rules", "Validate RFC 9113 strict rejection of CRLF/ambiguous CL", "Document end-to-end HTTP/2 hardening"),
     ("MTH-012", "MTH-226", "MTH-227"),
     "Enforce end-to-end HTTP/2 and reject ambiguous framing headers with 400.",
     ("RFC 9113", "PortSwigger Web Security Academy")),
    ("GraphQL & API Schema Audit Playbook", "api_security", "graphql_audit",
     ("graphql", "__schema", "persisted query", "openapi", "additionalproperties", "complexity"),
     ("Extract GraphQL/OpenAPI schema & operations", "Audit additionalProperties & undocumented shadow routes", "Review per-field resolver ACLs and Relay `node(id)`", "Check depth, alias, batching & persisted-query caps", "Verify RFC 9457 safe error envelopes"),
     ("MTH-016", "MTH-017", "MTH-304", "MTH-329"),
     "Enforce strict schemas, resolver-level auth, and query complexity caps.",
     ("OWASP API Security Top 10", "RFC 9457")),
    ("OAuth2, OIDC & PKCE Security Playbook", "api_security", "oauth_pkce",
     ("oauth2", "oidc", "pkce", "code_challenge", "par", "dpop", "redirect_uri"),
     ("Trace authorize -> PAR -> token -> refresh lifecycle", "Verify exact `redirect_uri` match & session-bound `state`", "Confirm S256 PKCE & DPoP proof replay protection", "Pin OIDC HTTPS issuer, `nonce`, `aud` & `azp`", "Audit refresh-token rotation & scope containment"),
     ("MTH-020", "MTH-279", "MTH-284", "MTH-289"),
     "Follow RFC 9700: exact redirect_uri, S256 PKCE, PAR/DPoP, and rotating tokens.",
     ("RFC 9700", "RFC 9449")),
    ("SAML & XML Signature Integrity Playbook", "api_security", "saml_xmldsig",
     ("c14n", "xml-dsig", "canonicalization", "inresponseto", "recipient", "xpath"),
     ("Inspect SAMLResponse XML structure & disabled DTDs", "Verify single-assertion schema enforcement", "Confirm XML-DSig C14N covers the exact Subject/Attribute node", "Validate `InResponseTo`, `Recipient`, `Audience` & timestamps", "Cross-check account-linking hygiene against verified claims"),
     ("MTH-021", "MTH-294", "MTH-295"),
     "Use vetted SAML libraries enforcing C14N strictness and single signed nodes.",
     ("OASIS SAML 2.0", "OWASP API Security Top 10")),
    ("WebSocket & SSE Frame Security Playbook", "api_security", "websocket_frames",
     ("websocket", "wss://", "graphql-ws", "sse", "eventsource", "upgrade"),
     ("Audit HTTP 101 Upgrade Origin, TLS & auth ticket", "Enumerate bidirectional frame types & subscribe actions", "Verify per-message & tenant authorization on every event", "Confirm SSE `Last-Event-ID` tenant scoping", "Test active stream termination on session revocation"),
     ("MTH-023", "MTH-309", "MTH-310"),
     "Require `wss://`, check Origin, and authorize every message continuously.",
     ("RFC 6455", "OWASP API Security Top 10")),
    ("Cache, CDN & Proxy Normalization Playbook", "web_security", "proxy_cache",
     ("cdn", "varnish", "surrogate", "proxy_pass", "%2f", "..;", "x-cache"),
     ("Map edge CDN, reverse proxy, and origin routing hops", "Compare delimiter decoding (`%2f`, `..;`, slashes) parity", "Probe cache Hit/Miss with unique cache busters", "Audit `Vary`, `Surrogate-Control` & unkeyed headers", "Enforce `private, no-store` on authenticated routes"),
     ("MTH-012", "MTH-013", "MTH-236", "MTH-241"),
     "Canonicalize paths once and exclude dynamic authenticated responses from shared caches.",
     ("RFC 9111", "PortSwigger Web Security Academy")),
    ("Elliptic Curves & Digital Signatures Playbook", "cryptography", "ecc_signatures",
     ("ecdsa", "ed25519", "x25519", "rfc 6979", "bls12-381", "cofactor"),
     ("Verify curve discriminant, order & point membership", "Inspect ECDSA signatures for repeated `r` or biased nonces", "Audit Ed25519/X25519 strictness & all-zero secret checks", "Verify BLS proof-of-possession & domain-separation tags", "Confirm recovered scalars match public keys (`d*G == Q`)"),
     ("MTH-038", "MTH-347", "MTH-352", "MTH-377"),
     "Use Curve25519/P-256, strict decoding, and RFC 6979 deterministic nonces.",
     ("CryptoHack", "RFC 6979")),
    ("Lattice Reduction & LLL Intuition Playbook", "cryptography", "lattice_lll",
     ("lll", "bkz", "lattice", "coppersmith", "hnp", "gaussian heuristic", "ml-kem"),
     ("Express unknown small quantities as modular linear relations", "Check column scaling & row/column basis conventions", "Compare target norm against Gaussian heuristic bounds", "Run bounded LLL/small_roots checking `±v` signs", "Document FIPS 203/204 modern PQC parameter guidance"),
     ("MTH-041", "MTH-357", "MTH-382"),
     "Maintain full uniform nonce entropy and deploy standardized FIPS 203/204 PQC.",
     ("CryptoHack", "FIPS 203/204")),
    ("PRNG State & Stream Reconstruction Playbook", "cryptography", "prng_state",
     ("mt19937", "lcg", "lfsr", "berlekamp", "prng", "untemper", "seed"),
     ("Collect consecutive outputs preserving exact bit widths", "Test LCG difference GCD, MT19937 untemper & LFSR Berlekamp-Massey", "Check narrow time-seed hypotheses inside challenge clues", "Predict >=3 unseen held-out samples verbatim", "Recommend OS CSPRNG migration (`secrets`, `getrandom`)"),
     ("MTH-039", "MTH-362", "MTH-363"),
     "Never use non-cryptographic PRNGs for tokens, keys, nonces, or salts.",
     ("CryptoHack", "NIST SP 800-90A")),
    ("Android, APK & DEX Reverse Engineering Playbook", "reverse_engineering", "android_apk",
     ("apk", "dex", "smali", "androidmanifest", "jadx", "apktool", "jni"),
     ("Unpack APK read-only & parse AndroidManifest flags", "Audit exported activities, receivers, providers & deep links", "Decompile DEX/Smali logic tracking verification paths", "Bridge JNI declarations into native `.so` libraries", "Document server-side validation & obfuscation limits"),
     ("MTH-053", "MTH-395", "MTH-396"),
     "Treat APK/DEX bytecode as public; enforce trust and secrets server-side.",
     ("CTF101", "Android Dev Docs")),
    ("WebAssembly (WASM) Static Analysis Playbook", "reverse_engineering", "wasm_re",
     ("wasm", "wat", "linear memory", "wasm2wat", "emscripten"),
     ("Verify `\\x00asm` magic & version header read-only", "Decode sections, types, imports, exports & data segments", "Inspect JS glue feeding tables and env initialization", "Map exported check functions statically in WAT", "Verify recovered constants against clean benign inputs"),
     ("MTH-052", "MTH-400", "MTH-401"),
     "Keep sensitive authorization logic off client-side WebAssembly modules.",
     ("W3C WASM Spec", "picoCTF")),
    ("Python & JVM Bytecode Inspection Playbook", "reverse_engineering", "bytecode_re",
     ("pyc", "co_consts", "marshal", "cafebabe", "javap", "invokedynamic", "msil"),
     ("Validate exact runtime magic & version headers read-only", "Inspect constant pools, metadata streams & bootstrap hooks", "Disassemble bytecode opcodes without executing untrusted code", "Annotate comparison/transformation logic cleanly", "Reproduce forward verification on benign test vectors"),
     ("MTH-051", "MTH-405", "MTH-410", "MTH-420"),
     "Do not embed secrets inside `.pyc`, `.class`, or CLR assemblies.",
     ("Python Internals", "JVMS Spec")),
    ("Heap & Allocator Safety Concepts Playbook", "binary_analysis", "heap_safety",
     ("heap", "malloc", "glibc", "tcache", "uaf", "double free", "allocator"),
     ("Verify binary & allocator build-ID versions read-only", "Trace allocation, resize, error-cleanup & free ownership", "Audit for UAF, double-free, and size-overflow invariants", "Reproduce benign boundary failures with ASan/UBSan in sandbox", "Deliver lifetime-safe remediation & fuzz regression test"),
     ("MTH-065", "MTH-443", "MTH-448"),
     "Clear freed pointers, bound allocation math, and fuzz continuously with ASan.",
     ("pwn.college", "CWE-416")),
    ("Memory Forensics & Volatility 3 Playbook", "digital_forensics", "volatility_memory",
     ("volatility", "memdump", "psscan", "pslist", "netscan", "malfind", "cmdline"),
     ("Record image SHA-256 & identify OS kernel banner", "Cross-check `pslist` vs `psscan` to surface unlinked entries", "Extract cmdlines, envars, open handles & network sockets", "Run targeted YARA/malfind triage separating benign JIT", "Correlate memory timeline with host logs & EVTX"),
     ("MTH-079", "MTH-491", "MTH-492"),
     "Acquire volatile memory early and forward immutable host logs off-box.",
     ("Volatility 3 Docs", "CTF101")),
    ("SQLite, WAL & Git Object Forensics Playbook", "digital_forensics", "sqlite_git",
     ("sqlite", "wal", "shm", "freelist", "reflog", "dangling", "packfile"),
     ("Copy DB + `-wal` + `-shm` preserving SHA-256 read-only", "Inspect schema, freelist & WAL frames via immutable mode", "Convert heterogeneous timestamps to UTC ISO-8601", "Inspect `.git` objects, reflog & unreachable packfile blobs", "Confirm leaked secrets are purged and rotated"),
     ("MTH-082", "MTH-085", "MTH-506", "MTH-511"),
     "Vacuum sensitive DBs, monitor repo commits, and rotate exposed credentials.",
     ("SQLite Format", "Git Internals")),
    ("Audio Spectrogram & DSP Steganography Playbook", "steganography", "audio_dsp",
     ("spectrogram", "fft", "nyquist", "l-r", "stereo", "dtmf", "sstv", "morse"),
     ("Inspect RIFF/media headers & trailing EOF bytes", "Split Left, Right & phase-inverted `L-R` channels", "Render linear & log FFT spectrograms up to Nyquist", "Measure DTMF/Morse/FSK tones & pulse durations", "Verify decoded output against clean baseline controls"),
     ("MTH-097", "MTH-098", "MTH-544", "MTH-549", "MTH-554"),
     "Remux and normalize untrusted audio dropping non-essential bands/chunks.",
     ("DSP Basics", "CTF101")),
    ("DNS, TLS & SMB Packet Forensics Playbook", "network_forensics", "dns_tls_smb",
     ("dns", "doh", "dot", "tls", "sni", "alpn", "smb2", "ntlm"),
     ("Compute capture hash, snaplen & protocol hierarchy", "Triage DNS TXT/CNAME entropy and DoH/DoT resolvers", "Audit TLS ClientHello SNI/ALPN/X.509 cert chains", "Enumerate SMB2/3 dialects, shares & carved transfers", "Correlate anomalies against Zeek UID flow logs"),
     ("MTH-109", "MTH-115", "MTH-597", "MTH-607", "MTH-612"),
     "Enforce TLS 1.3, disable SMB1, and monitor DNS egress entropy.",
     ("RFC 8446", "MS-SMB2")),
    ("Cloud IAM & IMDSv2 Security Playbook", "cloud_security", "iam_imds",
     ("iam", "assumerole", "externalid", "imds", "imdsv2", "169.254.169.254", "scp"),
     ("Evaluate effective IAM, trust policies, boundaries & SCPs", "Audit cross-account ExternalId & OIDC `sub`/`aud` pins", "Verify IMDSv2 session-token requirement & hop-limit=1", "Check storage ACLs, KMS separation & encrypted `.tfstate`", "Confirm multi-region immutable audit logging"),
     ("MTH-151", "MTH-152", "MTH-756", "MTH-761", "MTH-776"),
     "Enforce least-privilege IAM, IMDSv2, condition keys, and org SCP guardrails.",
     ("CIS Cloud", "AWS IAM Guide")),
    ("Kubernetes RBAC & NetworkPolicy Playbook", "container_security", "k8s_rbac_netpol",
     ("rbac", "clusterrole", "serviceaccount", "psa", "networkpolicy", "etcd"),
     ("Inventory Roles, ClusterRoles & dangerous verbs (`bind`, `impersonate`)", "Disable unnecessary ServiceAccount token automounting", "Enforce Pod Security Admission `restricted` labels", "Apply default-deny ingress/egress NetworkPolicies", "Confirm KMS-backed etcd encryption & Ingress TLS"),
     ("MTH-169", "MTH-170", "MTH-839", "MTH-849", "MTH-854"),
     "Scope minimal RBAC, enforce Restricted PSA, and isolate pod traffic.",
     ("CIS Kubernetes", "K8s PSA Docs")),
    ("Supply Chain, SBOM & CI Pipeline Playbook", "container_security", "supply_chain_ci",
     ("sbom", "spdx", "cyclonedx", "cosign", "slsa", "pull_request_target", "helm"),
     ("Audit Dockerfile multi-stage builds & OCI layer whiteouts", "Generate/verify SPDX or CycloneDX SBOM completeness", "Verify immutable digest-pinned Cosign/SLSA signatures", "Audit CI workflows for `pull_request_target` & token scope", "Render Helm templates locally through policy gates"),
     ("MTH-167", "MTH-814", "MTH-819", "MTH-859"),
     "Sign digest-pinned artifacts, enforce ephemeral CI runners, and verify SBOMs.",
     ("SLSA Framework", "OpenSSF Guide")),
    ("LLM Prompt-Injection & RAG Trust Playbook", "ai_security", "llm_rag_trust",
     ("prompt injection", "indirect", "rag", "vector db", "mcp", "safetensors"),
     ("Diagram untrusted edges across prompts, RAG chunks & tools", "Verify pre-retrieval tenant/role ACL filters on vector DBs", "Audit MCP JSON schemas & human approval gates", "Escape/validate LLM outputs per downstream sink", "Confirm safetensors weights & held-out eval harnesses"),
     ("MTH-136", "MTH-137", "MTH-138", "MTH-703", "MTH-723", "MTH-728"),
     "Keep policy/auth outside the model and treat every prompt/RAG/output as untrusted.",
     ("OWASP Top 10 for LLM Applications", "MITRE ATLAS")),
    ("Symbolic Execution & Z3 Constraint Playbook", "programming", "symbolic_z3",
     ("z3", "smt", "bitvec", "sat", "unsat", "backtracking", "csp"),
     ("Extract exact bit widths, signedness & domain bounds", "Encode constraints declaratively in Z3 BitVec/Int solvers", "Check `sat`, solution uniqueness & edge cases", "Cross-verify model against original forward specification", "Bound solver timeouts & memory cleanly"),
     ("MTH-186", "MTH-904", "MTH-905"),
     "Validate declarative models independently and bound solver resource usage.",
     ("Z3 Guide", "CP-Algorithms")),
    ("Compression, Overlay & Container Polyglots Playbook", "steganography", "polyglot_overlay",
     ("polyglot", "overlay", "concat", "eof", "zip offset", "zip bomb", "gzip"),
     ("Verify primary format magic & expected EOF boundaries", "Scan trailing bytes & end-anchored central directories", "Cap extraction depth, byte totals & compression ratios", "Validate each embedded format independently read-only", "Document parser discrepancy enabling dual-format reading"),
     ("MTH-104", "MTH-594", "MTH-968"),
     "Reject ambiguous multi-header files and enforce strict decompression limits.",
     ("CWE-409", "CTF101")),
    ("Multi-Stage Evidence Correlation DAG Playbook", "miscellaneous", "correlation_dag",
     ("dag", "correlation", "handoff", "multi-stage", "provenance", "chain"),
     ("Register every artifact SHA-256 and baseline type", "Create DAG nodes for facts, hypotheses & open clues", "Link cross-domain decoded outputs to downstream stages", "Prune disproved branches keeping audit notes intact", "Verify complete end-to-end provenance path"),
     ("MTH-211", "MTH-224", "MTH-1008"),
     "Track explicit provenance across every hop to eliminate skipped assumptions.",
     ("CTF101", "picoCTF")),
    ("Independent Verification & Anti-Decoy Playbook", "miscellaneous", "anti_decoy",
     ("decoy", "false positive", "recheck", "verify", "example flag", "provenance"),
     ("Trace candidate output origin to genuine artifact computation", "Filter docs, comments, help text & regex lookalikes", "Re-derive candidate using an independent second method", "Verify round-trip integrity against clean read-only inputs", "Record confidence score and explicit verifier sign-off"),
     ("MTH-224", "MTH-1013", "MTH-1014"),
     "Require independent second-method confirmation before accepting any result.",
     ("CTF101", "OWASP ASVS")),
    ("Post-Solve Defensive Writeup & Hardening Playbook", "miscellaneous", "defensive_writeup",
     ("writeup", "post-mortem", "hardening", "root cause", "mitigation", "repro"),
     ("Summarize problem classification & initial clues", "Record exact reproducible read-only commands & pivots", "Explain mistakes avoided & core underlying concept", "Map root-cause class to durable architectural mitigation", "Redact secrets/spoilers and verify clean step replay"),
     ("MTH-225", "MTH-1018", "MTH-1019"),
     "Convert every exercise into durable engineering habits and defensive controls.",
     ("OWASP ASVS", "picoCTF")),
    ("Modular Arithmetic, CRT & Number-Theoretic Equations Playbook", "mathematics", "number_theory",
     ("modular arithmetic", "crt", "chinese remainder", "xgcd", "bezout", "modinv", "tonelli-shanks", "totient", "congruence"),
     ("Reduce residues modulo each factor and verify pairwise gcd compatibility", "Compute exact Bezout coefficients and modular inverses via extended GCD", "Combine simultaneous congruences with standard or generalized CRT", "Evaluate Euler/Carmichael totients and quadratic residues (Legendre/Tonelli-Shanks)", "Substitute recovered solutions back into every original congruence verbatim"),
     ("MTH-196", "MTH-197", "MTH-915", "MTH-920", "MTH-930"),
     "Use exact arbitrary-precision integer math and verify gcd preconditions before inverting moduli.",
     ("CryptoHack", "CTF101")),
    ("Lattice Basis Reduction (LLL / CVP / SVP) & Hidden Number Playbook", "mathematics", "lattices",
     ("lll", "bkz", "cvp", "svp", "lattice", "hidden number", "hnp", "gaussian heuristic", "babai"),
     ("Translate bounded unknown integers into linear modular congruences or knapsack relations", "Construct integer basis matrices with balanced column weights and documented conventions", "Estimate target vector norm against Minkowski and Gaussian heuristic feasibility bounds", "Run bounded LLL/BKZ or Babai nearest-plane CVP checking both +v and -v signs", "Independently substitute recovered short vectors into original equations and bounds"),
     ("MTH-203", "MTH-955", "MTH-956", "MTH-959"),
     "Preserve full nonce entropy in cryptographic implementations and adopt conservative FIPS PQC lattice parameters.",
     ("CryptoHack", "FIPS 203/204")),
    ("Finite Fields GF(p^k), Linear Algebra & Berlekamp-Massey LFSR Playbook", "mathematics", "linear_algebra_gf",
     ("gf(2)", "gf(p)", "finite field", "galois", "gaussian elimination", "berlekamp-massey", "lfsr", "matrix", "minimal polynomial"),
     ("Identify base field characteristics, irreducible polynomials, and matrix dimensions explicitly", "Run exact bitmask or modular Gaussian elimination without floating-point arithmetic", "Compute rank, null-space dimension, and solution parametrization for singular systems", "Apply Berlekamp-Massey over GF(2) or GF(p) to recover shortest LFSR feedback polynomials", "Verify A*x == b and regenerate entire observed keystreams from recovered state"),
     ("MTH-199", "MTH-200", "MTH-206", "MTH-950", "MTH-951"),
     "Perform linear algebra and recurrence modeling over exact finite fields rather than floats, and avoid LFSRs for secrets.",
     ("CryptoHack", "CTF101")),
    ("Symbolic Constraint Solving (Z3/SMT), Combinatorics & Diophantine Playbook", "mathematics", "symbolic_constraints",
     ("z3", "smt", "diophantine", "pell", "continued fraction", "combinatorics", "generating function", "hensel", "groebner"),
     ("Formalize integer bounds, modular domains, and symmetry constraints without approximation", "Encode Diophantine, Pell, or multivariate polynomial systems in exact Z3/SymPy models", "Apply continued fractions, Hensel lifting, or inclusion-exclusion where closed forms exist", "Verify solution uniqueness and guard against under-constrained spurious models", "Cross-check derived witnesses against small-N brute-force oracles and raw equations"),
     ("MTH-204", "MTH-208", "MTH-209", "MTH-940", "MTH-945"),
     "Validate symbolic and combinatorial derivations against exact residual checks and bounded solver timeouts.",
     ("CryptoHack", "Z3 Guide")),
]

# Maps specialization -> pair of primary tactic indices (1..15) for deterministic
# cross-linking playbooks to `TTP-xxxx` IDs without circular imports.
_SPEC_TACTICS: dict[str, tuple[int, int]] = {
    "web_security": (6, 7),
    "api_security": (6, 7),
    "cryptography": (4, 5),
    "reverse_engineering": (8, 9),
    "binary_analysis": (9, 8),
    "digital_forensics": (10, 11),
    "steganography": (12, 11),
    "network_forensics": (13, 6),
    "osint": (3, 14),
    "ai_security": (7, 14),
    "cloud_security": (1, 14),
    "container_security": (11, 14),
    "programming": (5, 15),
    "mathematics": (5, 4),
    "miscellaneous": (14, 15),
}

_SPEC_INDEX: dict[str, int] = {
    "web_security": 0,
    "api_security": 1,
    "cryptography": 2,
    "reverse_engineering": 3,
    "binary_analysis": 4,
    "digital_forensics": 5,
    "steganography": 6,
    "network_forensics": 7,
    "osint": 8,
    "ai_security": 9,
    "cloud_security": 10,
    "container_security": 11,
    "programming": 12,
    "mathematics": 13,
    "miscellaneous": 14,
}


def deterministic_ttp_ids_for_playbook(category: str, playbook_num: int) -> list[str]:
    """Return 4 deterministic, semantically matched `TTP-xxxx` IDs for a playbook.

    Matches the slot layout in `intelligence/ttp_taxonomy.py` where each of the
    15 tactics (`TAC-01`..`TAC-15`) owns 70 consecutive TTPs
    (`TTP-{(t-1)*70+1:04d}`..`TTP-{t*70:04d}`), indexed cleanly by specialization.
    """
    t1, t2 = _SPEC_TACTICS.get(category, (1, 15))
    s_idx = _SPEC_INDEX.get(category, 0)
    # Within each tactic's 70 slots, specialization s_idx owns entries where
    # slot % 15 == s_idx (at least 4 entries per spec inside every tactic: 0,15,30,45).
    out: list[str] = []
    shift = (playbook_num % 4) * 15
    for tac in (t1, t2):
        base = (tac - 1) * 70
        slot_a = (s_idx + shift) % 60
        slot_b = (s_idx + shift + 15) % 60
        out.append(f"TTP-{base + slot_a + 1:04d}")
        out.append(f"TTP-{base + slot_b + 1:04d}")
    return list(dict.fromkeys(out))
