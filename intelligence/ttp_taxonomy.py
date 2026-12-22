#!/usr/bin/env python3
"""
STRIX CTF Educational TTP & Technical Analysis Technique Taxonomy
(`intelligence/ttp_taxonomy.py`).

Defines strictly defensive/educational analytical abstractions for authorized
CTF problem solving, standards compliance review, mathematical derivation,
static format parsing, and remediation verification:
- 15 Educational Tactics (`TAC-01`..`TAC-15`)
- 1,050 unique Educational TTP records (`TTP-0001`..`TTP-1050`, 70 per tactic)
- 1,050 unique Technical Analysis Techniques (`TEC-0001`..`TEC-1050`, 70 per specialization)
- Explicit `TAXONOMY_DEFINITIONS` distinguishing tactic vs TTP vs technique vs
  methodology vs skill vs tool_capability
- Bidirectional cross-links into `skills_catalog` (`SKL-*`) and
  `methodology_engine` (`MTH-*`, `PB-*`) with zero circular imports.
"""
from __future__ import annotations

import re
from typing import Any

from .methodology_engine import (
    METHODOLOGY_BY_ID,
    METHODOLOGY_CATALOG,
    PLAYBOOK_BY_ID,
    PLAYBOOKS,
    _normalize_category,
)
from .skills_catalog import SKILL_BY_ID, SKILLS_CATALOG, SPECIALIZATIONS

_TOKEN_RX = re.compile(r"[a-z0-9_./+-]{2,}", re.IGNORECASE)

TAXONOMY_DEFINITIONS: dict[str, dict[str, str]] = {
    "tactic": {
        "layer": "1_intent",
        "id_prefix": "TAC-",
        "summary": "High-level educational analytical objective describing *why* an investigation phase is performed.",
        "example": "TAC-04 — Cryptographic Transformations",
        "distinction": "Defines broad investigative intent; contains no single file format, command, or tool binding.",
    },
    "ttp": {
        "layer": "2_workflow_pattern",
        "id_prefix": "TTP-",
        "summary": "Recurring educational tactic-technique-procedure pattern combining intent, specialization context, and repeatable verification.",
        "example": "TTP-0213 — Cryptographic Transformations — Cryptography (Baseline Scoping)",
        "distinction": "Bridges a tactic (`TAC-*`) to concrete techniques (`TEC-*`), methodologies (`MTH-*`), and skills (`SKL-*`).",
    },
    "technique": {
        "layer": "3_analytical_method",
        "id_prefix": "TEC-",
        "summary": "Specific domain analysis method describing *how* to inspect, model, or test a technical artifact class.",
        "example": "TEC-0141 — Alphabet & Encoding Peeling: Header & Schema Check",
        "distinction": "Narrower than a methodology workflow; focuses on one falsifiable analytical operation with clear signals.",
    },
    "methodology": {
        "layer": "4_end_to_end_process",
        "id_prefix": "MTH-",
        "summary": "Ordered multi-step investigation playbook fragment with progressive hints, expected observations, and verification criteria.",
        "example": "MTH-035 — RSA Parameter Inspection & Standard Attack Triage",
        "distinction": "Sequences multiple techniques and skills into a repeatable phase-by-phase investigation.",
    },
    "skill": {
        "layer": "5_atomic_competency",
        "id_prefix": "SKL-",
        "summary": "Granular practitioner competency tied to trigger indicators, artifact types, references, known limitations, and test fixtures.",
        "example": "SKL-0001 — HTTP Request & Response Anatomy Inspection",
        "distinction": "Represents one verifiable analytical capability mapped to specialist roles and resource profiles.",
    },
    "tool_capability": {
        "layer": "6_execution_primitive",
        "id_prefix": "TOOL-",
        "summary": "Concrete read-only CLI utility, parser, or library capability invoked safely to gather structured observations.",
        "example": "readelf header decoding / tshark protocol hierarchy / exiftool metadata extraction",
        "distinction": "Provides raw measurements consumed by skills and techniques; never substitutes for human/verifier reasoning.",
    },
}

TACTICS: list[dict[str, Any]] = [
    {"tactic_id": "TAC-01", "order": 1, "name": "Problem Classification", "slug": "problem_classification",
     "objective": "Categorize an authorized challenge or artifact set into primary/secondary technical domains using objective cues.",
     "primary_outputs": ["domain classification", "initial clue ledger", "recommended playbook ID"]},
    {"tactic_id": "TAC-02", "order": 2, "name": "Technical Concept Identification", "slug": "concept_identification",
     "objective": "Identify the underlying RFC, CWE, mathematical theorem, algorithm, or protocol concept governing observed behavior.",
     "primary_outputs": ["concept mapping", "standards references", "assumption checklist"]},
    {"tactic_id": "TAC-03", "order": 3, "name": "Artifact Inspection", "slug": "artifact_inspection",
     "objective": "Collect baseline checksums, sizes, magic bytes, permissions, metadata, and structural summaries strictly read-only.",
     "primary_outputs": ["SHA-256 manifest", "file-type profile", "metadata inventory"]},
    {"tactic_id": "TAC-04", "order": 4, "name": "Cryptographic Transformations", "slug": "cryptographic_transformations",
     "objective": "Analyze deterministic encodings, ciphers, key schedules, KDFs, MACs, signatures, and padding compliance mathematically.",
     "primary_outputs": ["encoding chain", "primitive classification", "round-trip check"]},
    {"tactic_id": "TAC-05", "order": 5, "name": "Mathematical Analysis", "slug": "mathematical_analysis",
     "objective": "Formulate exact number-theoretic, algebraic, combinatorial, linear, lattice, or discrete models free of rounding error.",
     "primary_outputs": ["symbolic formulation", "exact solution witness", "residual verification"]},
    {"tactic_id": "TAC-06", "order": 6, "name": "Protocol Interpretation", "slug": "protocol_interpretation",
     "objective": "Parse wire syntax, state machines, framing rules, auth handshakes, and normalization parity against formal specifications.",
     "primary_outputs": ["state-transition map", "header/frame table", "RFC compliance diffs"]},
    {"tactic_id": "TAC-07", "order": 7, "name": "Source-Code Investigation", "slug": "source_code_investigation",
     "objective": "Trace untrusted inputs, trust boundaries, parser assumptions, and authorization guards across source files and configs.",
     "primary_outputs": ["source-to-sink trace", "authz matrix", "root-cause line citation"]},
    {"tactic_id": "TAC-08", "order": 8, "name": "Reverse Engineering Concepts", "slug": "reverse_engineering_concepts",
     "objective": "Reconstruct program intent, control flow, data layouts, and bytecode semantics without executing untrusted artifacts unsafely.",
     "primary_outputs": ["CFG annotation", "recovered constants", "clean-room pseudocode"]},
    {"tactic_id": "TAC-09", "order": 9, "name": "Binary Structure Interpretation", "slug": "binary_structure_interpretation",
     "objective": "Inspect executable headers, sections, segments, ABI boundaries, hardening mitigations, and loader metadata read-only.",
     "primary_outputs": ["section/segment map", "mitigation scorecard", "dependency list"]},
    {"tactic_id": "TAC-10", "order": 10, "name": "Digital Evidence Reconstruction", "slug": "digital_evidence_reconstruction",
     "objective": "Recover deleted records, journals, timelines, and host artifacts while preserving forensic integrity and UTC alignment.",
     "primary_outputs": ["UTC timeline", "recovered records", "provenance chain"]},
    {"tactic_id": "TAC-11", "order": 11, "name": "File-Format Analysis", "slug": "file_format_analysis",
     "objective": "Validate container headers, chunks, boxes, revisions, offsets, and EOF boundaries strictly against format specifications.",
     "primary_outputs": ["offset table", "integrity checksums", "anomaly inventory"]},
    {"tactic_id": "TAC-12", "order": 12, "name": "Steganographic Evidence Analysis", "slug": "steganographic_evidence_analysis",
     "objective": "Evaluate hidden metadata, bit planes, frequency spectra, invisible codepoints, and overlays against clean control baselines.",
     "primary_outputs": ["channel/band profile", "control delta", "extracted overlay check"]},
    {"tactic_id": "TAC-13", "order": 13, "name": "Network Capture Interpretation", "slug": "network_capture_interpretation",
     "objective": "Triage packet captures, flow summaries, stream reassembly, DNS/TLS/enterprise metadata, and covert timing/entropy anomalies.",
     "primary_outputs": ["protocol hierarchy", "stream timeline", "flow anomaly list"]},
    {"tactic_id": "TAC-14", "order": 14, "name": "Technical Hypothesis Evaluation", "slug": "hypothesis_evaluation",
     "objective": "Formulate narrow falsifiable hypotheses, compare paired controls, prune refuted dead ends, and correlate cross-artifact evidence.",
     "primary_outputs": ["hypothesis ledger", "supporting/refuting evidence", "pivot rationale"]},
    {"tactic_id": "TAC-15", "order": 15, "name": "Independent Verification", "slug": "independent_verification",
     "objective": "Reproduce findings via an independent second method, reject decoys, confirm defensive fixes, and record reproducible writeups.",
     "primary_outputs": ["independent re-check", "decoy exclusion log", "defensive takeaway"]},
]

TACTIC_BY_ID: dict[str, dict[str, Any]] = {t["tactic_id"]: t for t in TACTICS}

# Domain descriptors for all 15 specializations (exact alignment with SPECIALIZATIONS).
_SPEC_META: dict[str, tuple[str, str, tuple[str, ...], str, str]] = {
    "web_security": ("Web Security", "HTTP/HTML/proxy artifact", ("curl", "mitmproxy", "playwright", "ripgrep"), "RFC 9110 / OWASP WSTG", "server-side trust and context-aware output encoding"),
    "api_security": ("API Security", "OpenAPI/JSON/JWT/HAR artifact", ("curl", "jq", "mitmproxy", "openssl"), "OWASP API Top 10 / RFC 9700", "strict schema validation and claim-bound authorization"),
    "cryptography": ("Cryptography", "ciphertext/key/signature artifact", ("python3", "openssl", "sympy", "sagemath"), "CryptoHack / NIST FIPS", "modern AEAD, CSPRNG entropy, and constant-time checks"),
    "reverse_engineering": ("Reverse Engineering", "executable/bytecode/firmware artifact", ("file", "strings", "ghidra", "radare2"), "pwn.college / System V ABI", "server-side validation without client-secret reliance"),
    "binary_analysis": ("Binary Analysis", "ELF/PE/C/core-dump artifact", ("checksec", "readelf", "objdump", "gdb"), "CWE Memory Safety / ELF ABI", "Full RELRO, PIE, NX, SSP, and memory-safe interfaces"),
    "digital_forensics": ("Digital Forensics", "disk/memory/SQLite/log artifact", ("fls", "mmls", "sqlite3", "vol"), "NIST SP 800-86", "read-only preservation and immutable off-host logging"),
    "steganography": ("Steganography", "image/audio/media/UTF-8 artifact", ("exiftool", "file", "ffmpeg", "python3"), "ISO Media Specs / Unicode TR36", "strict ingestion re-encoding and metadata stripping"),
    "network_forensics": ("Network Forensics", "PCAP/PCAPNG/Zeek artifact", ("tshark", "wireshark", "scapy", "jq"), "IETF RFCs / Zeek Schema", "TLS 1.3 transport hygiene and egress anomaly monitoring"),
    "osint": ("OSINT Research", "DNS/CT/RDAP/archive artifact", ("jq", "curl", "exiftool", "python3"), "RFC 7489 / RFC 6962", "passive-only scope and public-footprint minimization"),
    "ai_security": ("AI & LLM Security", "prompt/RAG/MCP/model artifact", ("python3", "ripgrep", "jq", "file"), "OWASP LLM Top 10 / NIST AI RMF", "externalized policy gates and untrusted-output sanitization"),
    "cloud_security": ("Cloud Security", "IAM/IaC/storage/trail artifact", ("jq", "ripgrep", "python3", "openssl"), "CIS Cloud Benchmarks", "least-privilege IAM, IMDSv2, and immutable audit trails"),
    "container_security": ("Container & K8s", "Dockerfile/OCI/K8s/SBOM artifact", ("jq", "ripgrep", "file", "openssl"), "CIS Kubernetes / SLSA", "non-root minimal images, Restricted PSA, and default-deny netpol"),
    "programming": ("Algorithmic Programming", "code/grammar/constraint artifact", ("python3", "z3", "ripgrep", "jq"), "CP-Algorithms / CWE-78", "bounded complexity, pure parsers, and zero dynamic eval"),
    "mathematics": ("Applied Mathematics", "equation/field/lattice artifact", ("python3", "sympy", "sagemath"), "CryptoHack / RFC 6090", "exact arbitrary-precision arithmetic and verified invariants"),
    "miscellaneous": ("Cross-Domain Misc", "archive/encoding/sensor artifact", ("file", "xxd", "python3", "jq"), "OWASP ASVS / RFC 3339", "hash-verified triage, safe parsing, and independent checks"),
}

# 5 distinct operational angles inside each tactic (slot // 15 in 0..4).
_TTP_ANGLES: tuple[tuple[str, str, str, str], ...] = (
    ("Baseline Scoping",
     "establish an authorized read-only baseline for {spec} ({artifact}) under {tactic}.",
     "During {tactic}, record checksums, format bounds, and initial clues in {spec} ({artifact}), mapping relevant {ref} controls without altering source state.",
     "Maintain clean baseline inventories before deeper {spec} {tactic} analysis: enforce {defense}."),
    ("Structural Decomposition",
     "decompose {spec} ({artifact}) fields, segments, or components cleanly during {tactic}.",
     "Parse {artifact} strictly against {ref} grammars, enumerating headers, relationships, offsets, and trust boundaries supporting {tactic}.",
     "Enforce strict schema parsing and boundary validation in {spec}: prioritize {defense}."),
    ("Anomaly & Drift Detection",
     "surface structural, statistical, or policy drift in {spec} ({artifact}) relevant to {tactic}.",
     "Compare observed {spec} attributes against canonical {ref} expectations and clean baselines to isolate repeatable {tactic} anomalies.",
     "Instrument baseline monitoring to catch {spec} drift early: apply {defense}."),
    ("Cross-Layer Correlation",
     "correlate {spec} ({artifact}) observations across companion sources within {tactic}.",
     "Link verified {tactic} findings in {spec} to adjacent protocols, timestamps, symbols, or configurations using explicit evidence references.",
     "Eliminate cross-layer parity gaps across {spec} components: uphold {defense}."),
    ("Verification & Remediation Mapping",
     "verify {tactic} conclusions on {spec} ({artifact}) independently and document durable fixes.",
     "Reproduce {tactic} findings on a clean read-only copy of {artifact}, filter decoys, and map root causes to {ref}-aligned fixes.",
     "Close verified {spec} findings with regression checks and {defense}."),
)

# 14 focused technical analysis domains per specialization (14 * 5 = 70 techniques each).
_TECHNIQUE_DOMAINS: dict[str, tuple[tuple[str, str], ...]] = {
    "web_security": (
        ("HTTP Status & Header Anatomy", "http_headers"),
        ("Redirect & Location Validation", "redirects"),
        ("Cookie Prefix & Scope Parsing", "cookies"),
        ("DOM Source-to-Sink Dataflow", "dom_flow"),
        ("CSP Directive & Nonce Audit", "csp"),
        ("CORS Preflight & Origin Check", "cors"),
        ("Template Context Separation", "templates"),
        ("SQL Parameterization Diffing", "sql_diff"),
        ("Path Canonicalization Parity", "path_norm"),
        ("SSRF URL-Parser Comparison", "ssrf_parse"),
        ("CSRF & SameSite Gate Review", "csrf_samesite"),
        ("Cache Key & Vary Inspection", "cache_key"),
        ("Proxy Framing Normalization", "http_framing"),
        ("Upload MIME & Magic Check", "uploads"),
    ),
    "api_security": (
        ("OpenAPI Operation Inventory", "openapi"),
        ("GraphQL Schema & Edge Mapping", "graphql"),
        ("GraphQL Cost & Depth Audit", "gql_cost"),
        ("REST Verb & Override Parity", "http_verbs"),
        ("JSON Content-Type Strictness", "content_type"),
        ("JWT Header & Alg Pinning", "jwt_alg"),
        ("JWT Claims & Audience Check", "jwt_claims"),
        ("JWKS Key-Locator Verification", "jwks"),
        ("OAuth2 Redirect & PKCE Check", "oauth_pkce"),
        ("OAuth2 DPoP & PAR Proofing", "oauth_dpop"),
        ("SAML C14N Assertion Scope", "saml_c14n"),
        ("WebSocket Frame Auth Review", "ws_auth"),
        ("Webhook HMAC & Replay Check", "webhooks"),
        ("Problem-Details Error Hygiene", "api_errors"),
    ),
    "cryptography": (
        ("Alphabet & Encoding Peeling", "encodings"),
        ("Index of Coincidence Sweeping", "classical_ioc"),
        ("XOR Hamming & Crib Scoring", "xor_stream"),
        ("Block Alignment & ECB Check", "block_ecb"),
        ("AEAD Nonce & AAD Verification", "aead"),
        ("Hash & KDF Parameter Review", "kdf_hash"),
        ("RSA ASN.1 & Key Extraction", "rsa_parse"),
        ("RSA Padding (OAEP/PSS) Check", "rsa_padding"),
        ("DH Group Order Assessment", "dh_order"),
        ("ECDSA Nonce & Low-S Check", "ecdsa_nonce"),
        ("Ed25519/X25519 Point Hygiene", "curve25519"),
        ("PRNG State & Period Triage", "prng"),
        ("Lattice Scaling & Norm Bound", "lattices"),
        ("Shamir Share & VSS Check", "shamir"),
    ),
    "reverse_engineering": (
        ("ELF Program & Section Mapping", "elf_map"),
        ("PE Import & TLS Callback Scan", "pe_scan"),
        ("Mach-O Slice & Command Parse", "macho_parse"),
        ("String & UTF-16 Anchor Lookup", "strings_ref"),
        ("Demangled Symbol & XREF Trace", "xrefs"),
        ("Constructor & Init Hook Audit", "init_hooks"),
        ("Go pclntab Function Recovery", "go_re"),
        ("C++ RTTI & Vtable Rebuild", "cpp_rtti"),
        ("Python .pyc Code-Object Dis", "pyc_dis"),
        ("JVM .class Constant Pool Read", "jvm_re"),
        ("Android DEX & JNI Bridging", "apk_re"),
        ("WASM Section & WAT Decoding", "wasm_re"),
        ("Firmware SquashFS/DTB Mapping", "firmware_re"),
        ("Custom VM Opcode Lifting", "vm_lift"),
    ),
    "binary_analysis": (
        ("checksec Mitigation Baseline", "checksec"),
        ("Dynamic DT_NEEDED & RPATH", "loader"),
        ("NX & PT_GNU_STACK Inspection", "nx_wx"),
        ("Stack Canary Frame Verification", "canary"),
        ("PIE & Relocation Table Review", "pie_relro"),
        ("Format-String Callsite Scan", "fmt_str"),
        ("Integer Width & Sign Audit", "int_safety"),
        ("Buffer & Off-by-One Tracing", "bounds"),
        ("Allocator Lifetime & UAF Map", "heap_life"),
        ("Signal & Thread Safety Review", "concurrency"),
        ("Seccomp-BPF Filter Decoding", "seccomp"),
        ("Privilege-Drop Order Audit", "priv_drop"),
        ("Core-Dump Build-ID & BT Check", "coredump"),
        ("Sanitizer Harness Verification", "fuzz_asan"),
    ),
    "digital_forensics": (
        ("SHA-256 Read-Only Acquisition", "acquire"),
        ("MBR/GPT Partition Offset Map", "partitions"),
        ("EXT4 Inode & Journal Triage", "ext4"),
        ("NTFS $MFT & $SI/$FN Compare", "ntfs"),
        ("FAT32/exFAT Cluster Walking", "fat32"),
        ("SQLite WAL & Freelist Read", "sqlite"),
        ("Windows EVTX Event Correlation", "evtx"),
        ("Registry Hive & Run-Key Parse", "registry"),
        ("Linux auth.log & Auditd Review", "linux_logs"),
        ("Browser Epoch Normalization", "browser"),
        ("Git Reflog & Dangling Objects", "git_forensics"),
        ("PDF Incremental Revision Diff", "pdf_forensics"),
        ("OOXML/OLE2 Static Macro Check", "office"),
        ("Volatility Process/Net Cross", "memory"),
    ),
    "steganography": (
        ("Magic & CRC32 Chunk Checking", "chunk_crc"),
        ("PNG Ancillary Text Extraction", "png_chunks"),
        ("JPEG APPn & Trailing FF D9", "jpeg_markers"),
        ("BMP Row-Stride Padding Scan", "bmp_padding"),
        ("GIF Delay & Disposal Review", "gif_blocks"),
        ("WebP/AVIF ISOBMFF Box Walk", "isobmff"),
        ("Color Palette Slot Inspection", "palette"),
        ("Lossless Bit-Plane Isolation", "bitplanes"),
        ("WAV RIFF & EOF Trailing Check", "wav_riff"),
        ("Stereo L-R & Phase Inversion", "stereo_lr"),
        ("Linear/Log FFT Spectrograms", "spectrogram"),
        ("DTMF/Morse/FSK Tone Measure", "tonal"),
        ("Unicode ZWSP & Tag Scanning", "unicode_zwsp"),
        ("Homoglyph & Polyglot Diffing", "polyglots"),
    ),
    "network_forensics": (
        ("PCAPNG Block & Snaplen Audit", "pcapng"),
        ("Protocol Hierarchy Profiling", "proto_mix"),
        ("TCP Seq/Retransmit Reassembly", "tcp_stream"),
        ("DNS Record & Label Entropy", "dns_entropy"),
        ("DoH/DoT Resolver Inventory", "doh_dot"),
        ("TLS SNI/ALPN/X.509 Review", "tls_meta"),
        ("HTTP Chunked/Gzip Carving", "http_carve"),
        ("SMB2 Dialect & File Carving", "smb2"),
        ("FTP/TFTP/Telnet Clear Carve", "cleartext"),
        ("SMTP/IMAP MIME Extraction", "mail_pcap"),
        ("ICMP Echo Sequence Ordering", "icmp_seq"),
        ("ARP/DHCP Conflict Tracking", "lan_arp"),
        ("USB HID Modifier Decoding", "usb_hid"),
        ("802.11/BLE/Zeek Correlation", "wireless_zeek"),
    ),
    "osint": (
        ("Passive Scope Boundary Check", "scope"),
        ("SPF/DKIM/DMARC Record Audit", "email_auth"),
        ("CT Log Hostname Enumeration", "ct_logs"),
        ("RDAP/ASN Ownership Mapping", "rdap_asn"),
        ("Archive Snapshot Diffing", "wayback"),
        ("Git Author & Email Hygiene", "git_meta"),
        ("Package Registry Owner Review", "pkg_meta"),
        ("EXIF/XMP/GPS Extraction", "media_exif"),
        ("Landmark & Shadow Triangulate", "geoint"),
        ("Video Keyframe Sourcing", "keyframes"),
        ("ADS-B/AIS Track Continuity", "beacons"),
        ("Corporate Registry Matching", "corp_reg"),
        ("Handle Collision Filtering", "handles"),
        ("Provenance & Confidence Log", "provenance"),
    ),
    "ai_security": (
        ("Prompt-Assembly Flow Mapping", "prompt_flow"),
        ("Direct Override Boundary Test", "direct_pi"),
        ("Indirect RAG Markup Scrubbing", "indirect_pi"),
        ("Encoded Input Normalization", "pi_encoding"),
        ("System-Prompt Secret Scanning", "prompt_leak"),
        ("Pre-Retrieval ACL Verification", "rag_acl"),
        ("Embedding Privacy Assessment", "embeddings"),
        ("MCP JSON-Schema Strictness", "mcp_schema"),
        ("Approval-Gate Policy Review", "agency_gate"),
        ("Output Sink Encoding Audit", "output_sinks"),
        ("Safetensors Format Check", "model_fmt"),
        ("Dataset Manifest Provenance", "dataset_qa"),
        ("Token/Recursion Budget Caps", "ai_dos"),
        ("Offline Eval Drift Scoring", "eval_drift"),
    ),
    "cloud_security": (
        ("IAM Wildcard & Condition Scan", "iam_policy"),
        ("Cross-Account ExternalId Audit", "iam_trust"),
        ("OIDC Federation Claim Pinning", "oidc_cloud"),
        ("Bucket ACL & Public Flags", "storage_acl"),
        ("IMDSv2 Token & Hop-Limit", "imds"),
        ("KMS Separation & Rotation", "kms"),
        ("Terraform State Secret Scan", "tfstate"),
        ("IPv4/IPv6 Security-Group Diff", "vpc_rules"),
        ("Multi-Region Audit Trail", "cloudtrail"),
        ("Backup/Snapshot Sharing Check", "snapshots"),
        ("Serverless Role Scoping", "serverless"),
        ("Managed DB TLS & Access", "cloud_db"),
        ("Org SCP Guardrail Evaluation", "org_scp"),
        ("Dangling CNAME DNS Audit", "cloud_dns"),
    ),
    "container_security": (
        ("Dockerfile USER & Context", "dockerfile"),
        ("Multi-Stage Artifact Review", "multistage"),
        ("OCI Layer Whiteout Scanning", "oci_layers"),
        ("SPDX/CycloneDX SBOM Audit", "sbom"),
        ("Cosign Digest Verification", "cosign"),
        ("Linux Capability Drop Check", "cap_drop"),
        ("Seccomp/AppArmor Profile Read", "seccomp_ctr"),
        ("RO Rootfs & Resource Caps", "rootfs_caps"),
        ("Docker Socket/HostPath Check", "host_mounts"),
        ("K8s RBAC Verb Escalation", "k8s_rbac"),
        ("ServiceAccount Token Mount", "sa_token"),
        ("PSA Restricted Label Audit", "k8s_psa"),
        ("NetworkPolicy Default-Deny", "k8s_netpol"),
        ("CI Runner & etcd TLS Review", "ci_etcd"),
    ),
    "programming": (
        ("Constraint & Edge Extraction", "constraints"),
        ("Complexity Budget Estimation", "complexity"),
        ("DP State & Base Verification", "dp_state"),
        ("Graph Traversal Selection", "graph_algo"),
        ("DSU & MST Connectivity Check", "dsu_mst"),
        ("Range-Query Index Auditing", "range_ds"),
        ("String Match Double Hashing", "string_algo"),
        ("Bitmask & Width Parenthesizing", "bit_ops"),
        ("Recursive-Descent AST Parse", "ast_parse"),
        ("Regex ReDoS & Anchor Check", "regex_safe"),
        ("Binary Struct/TLV Unpacking", "struct_tlv"),
        ("Esolang Bounded Simulation", "esolang"),
        ("Z3 BitVec Model Validation", "z3_model"),
        ("Differential Oracle Testing", "diff_test"),
    ),
    "mathematics": (
        ("Domain Precondition Check", "domain"),
        ("Extended GCD & Inverse Proof", "xgcd"),
        ("CRT Compatibility Testing", "crt"),
        ("Totient & Order Computation", "group_order"),
        ("Legendre & Tonelli-Shanks", "quad_res"),
        ("Miller-Rabin Round Auditing", "primality"),
        ("Continued Fraction Convergents", "cont_frac"),
        ("Polynomial GCD & Hensel Lift", "poly_ring"),
        ("GF(2) XOR Row Reduction", "gf2_linalg"),
        ("Modular Matrix Invertibility", "mod_matrix"),
        ("Lattice Weight Balancing", "lattice_wt"),
        ("Curve Discriminant & Order", "ecc_law"),
        ("Reed-Solomon Syndrome Check", "rs_code"),
        ("Exact Cross-Product Geometry", "exact_geom"),
    ),
    "miscellaneous": (
        ("Magic-Byte & Type Triage", "magic_triage"),
        ("Archive Expansion-Ratio Cap", "archive_cap"),
        ("Barcode Quiet-Zone Recovery", "barcodes"),
        ("Base-N Alphabet Profiling", "base_n"),
        ("Unicode NFC/NFKC Diffing", "unicode_norm"),
        ("Epoch Origin Normalization", "epochs"),
        ("Safe YAML/TOML Parsing", "safe_config"),
        ("Sparse/ACL/Xattr Inspection", "linux_meta"),
        ("IQ Sample Rate & Mod Check", "sdr_iq"),
        ("UART/SPI/I2C Period Measure", "logic_bus"),
        ("CAN Arbitration ID Grouping", "can_bus"),
        ("Font CMap/3D Slice Auditing", "font_3d"),
        ("SAT Logic Rule Anchoring", "logic_sat"),
        ("Hash Dedup & Decoy Filtering", "dedup_decoy"),
    ),
}

_TECH_MODES: tuple[tuple[str, str, str, str], ...] = (
    ("Header & Schema Check",
     "Verify baseline structure, magic bytes, schemas, or preconditions for {domain}.",
     "Read-only artifact containing {domain} metadata",
     "Exact field names, magic offsets, or precondition pass/fail output"),
    ("Pattern & Signal Extraction",
     "Extract concrete indicators, anomalies, or key entries characterizing {domain}.",
     "Baseline profile completed for {domain}",
     "Indexed list of extracted {domain} values tied to exact byte/line offsets"),
    ("Differential Control Test",
     "Compare observed {domain} attributes against clean controls or paired benign inputs.",
     "Two comparable inputs or documented {ref} reference",
     "Repeatable delta distinguishing genuine {domain} signals from noise"),
    ("Constraint & Invariant Proof",
     "Validate boundary limits, algebraic relations, or trust invariants governing {domain}.",
     "Extracted parameters or code lines for {domain}",
     "Zero residual mismatch against stated {domain} specification invariants"),
    ("Reproducibility Verification",
     "Re-confirm {domain} findings independently from a clean read-only copy and record mitigations.",
     "Candidate observation from prior {domain} analysis",
     "Independent second-method confirmation with documented {defense} control"),
)


def _build_taxonomy() -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    # Pre-index skills & methodologies by category for O(1) lookup (keeps import fast).
    skills_by_cat: dict[str, list[str]] = {}
    for rec in SKILLS_CATALOG:
        skills_by_cat.setdefault(rec["category"], []).append(rec["skill_id"])
    mths_by_cat: dict[str, list[str]] = {}
    for rec in METHODOLOGY_CATALOG:
        mths_by_cat.setdefault(rec["category"], []).append(rec["methodology_id"])

    techniques: list[dict[str, Any]] = []
    tec_by_cat_tac: dict[tuple[str, str], list[str]] = {}
    tec_idx = 1
    for s_idx, spec in enumerate(SPECIALIZATIONS):
        spec_label, artifact, tools, ref, defense = _SPEC_META[spec]
        domains = _TECHNIQUE_DOMAINS[spec]
        cat_skills = skills_by_cat.get(spec, [])
        for d_idx, (domain_label, sub_slug) in enumerate(domains):
            for m_idx, (mode_label, desc_tpl, prereq_tpl, sig_tpl) in enumerate(_TECH_MODES):
                tec_id = f"TEC-{tec_idx:04d}"
                local_slot = d_idx * len(_TECH_MODES) + m_idx  # 0..69
                tac_num = (local_slot % 15) + 1
                tac_id = f"TAC-{tac_num:02d}"
                skill_pick = [
                    cat_skills[local_slot % len(cat_skills)],
                    cat_skills[(local_slot + 17) % len(cat_skills)],
                ]
                t_rec: dict[str, Any] = {
                    "technique_id": tec_id,
                    "kind": "technique",
                    "title": f"{domain_label}: {mode_label}",
                    "category": spec,
                    "subtopic": sub_slug,
                    "tactic_id": tac_id,
                    "description": desc_tpl.format(domain=domain_label, ref=ref, defense=defense),
                    "prerequisites": prereq_tpl.format(domain=domain_label, ref=ref),
                    "expected_signals": sig_tpl.format(domain=domain_label, ref=ref, defense=defense),
                    "verification_check": (
                        f"Re-execute {domain_label} ({mode_label.lower()}) read-only and confirm "
                        f"output matches {ref} invariants."
                    ),
                    "ttp_ids": [],  # Back-filled deterministically below.
                    "skill_ids": list(dict.fromkeys(skill_pick)),
                    "tool_names": list(tools[:3]),
                }
                techniques.append(t_rec)
                tec_by_cat_tac.setdefault((spec, tac_id), []).append(tec_id)
                tec_idx += 1

    ttps: list[dict[str, Any]] = []
    ttp_by_cat_tac: dict[tuple[str, str], list[str]] = {}
    ttp_idx = 1
    for t_num, tac in enumerate(TACTICS, start=1):
        tac_id = tac["tactic_id"]
        tac_name = tac["name"]
        for slot in range(70):
            s_idx = slot % len(SPECIALIZATIONS)
            spec = SPECIALIZATIONS[s_idx]
            angle_idx = slot // len(SPECIALIZATIONS)  # 0..4
            spec_label, artifact, tools, ref, defense = _SPEC_META[spec]
            angle_label, obj_tpl, proc_tpl, take_tpl = _TTP_ANGLES[angle_idx]
            ttp_id = f"TTP-{ttp_idx:04d}"

            cat_skills = skills_by_cat.get(spec, [])
            cat_mths = mths_by_cat.get(spec, [])
            m_pos = (t_num * 3 + slot) % len(cat_mths)
            s_pos = (t_num * 7 + slot) % len(cat_skills)
            linked_tecs = tec_by_cat_tac.get((spec, tac_id), [])
            tec_slice = linked_tecs[angle_idx % len(linked_tecs):][:2] if linked_tecs else []
            if not tec_slice and linked_tecs:
                tec_slice = linked_tecs[:2]

            ttp_rec: dict[str, Any] = {
                "ttp_id": ttp_id,
                "kind": "ttp",
                "title": f"{tac_name} — {spec_label} ({angle_label})",
                "tactic_id": tac_id,
                "tactic_name": tac_name,
                "category": spec,
                "objective": f"Apply {tac_name.lower()} to " + obj_tpl.format(spec=spec_label, artifact=artifact, tactic=tac_name.lower(), ref=ref, defense=defense),
                "procedure": proc_tpl.format(spec=spec_label, artifact=artifact, tactic=tac_name.lower(), ref=ref, defense=defense),
                "defensive_takeaway": take_tpl.format(spec=spec_label, artifact=artifact, tactic=tac_name.lower(), ref=ref, defense=defense),
                "technique_ids": tec_slice,
                "methodology_ids": list(dict.fromkeys([cat_mths[m_pos], cat_mths[(m_pos + 11) % len(cat_mths)]])),
                "skill_ids": list(dict.fromkeys([cat_skills[s_pos], cat_skills[(s_pos + 23) % len(cat_skills)]])),
                "tool_names": list(tools),
            }
            ttps.append(ttp_rec)
            ttp_by_cat_tac.setdefault((spec, tac_id), []).append(ttp_id)
            ttp_idx += 1

    # Back-fill valid TTP IDs onto every technique matching (category, tactic_id).
    for tec in techniques:
        matching_ttps = ttp_by_cat_tac.get((tec["category"], tec["tactic_id"]), [])
        if matching_ttps:
            tec["ttp_ids"] = list(matching_ttps[:2])
        else:
            # Fallback to first TTP inside the tactic (covers slots 60..69 edge if needed).
            t_num = int(tec["tactic_id"].split("-")[1])
            tec["ttp_ids"] = [f"TTP-{(t_num - 1) * 70 + 1:04d}"]

    return ttps, techniques


TTPS_CATALOG, TECHNIQUES_CATALOG = _build_taxonomy()
TTP_BY_ID: dict[str, dict[str, Any]] = {rec["ttp_id"]: rec for rec in TTPS_CATALOG}
TECHNIQUE_BY_ID: dict[str, dict[str, Any]] = {rec["technique_id"]: rec for rec in TECHNIQUES_CATALOG}


def get_ttp(ttp_id: str) -> dict[str, Any] | None:
    """Return a TTP record by canonical ID (`TTP-0001`)."""
    return TTP_BY_ID.get(str(ttp_id or "").strip().upper())


def list_ttps(
    *,
    tactic_id: str | None = None,
    category: str | None = None,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """Filter TTPs by tactic ID and/or specialization category."""
    tac_norm = tactic_id.strip().upper() if tactic_id else ""
    cat_norm = _normalize_category(category) if category else ""
    out: list[dict[str, Any]] = []
    for rec in TTPS_CATALOG:
        if tac_norm and rec["tactic_id"] != tac_norm:
            continue
        if cat_norm and rec["category"] != cat_norm:
            continue
        out.append(rec)
        if limit is not None and len(out) >= limit:
            break
    return out


def search_ttps(
    query: str,
    *,
    tactic_id: str | None = None,
    category: str | None = None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Keyword-rank educational TTPs matching a query."""
    q_l = str(query or "").lower()
    q_toks = set(_TOKEN_RX.findall(q_l))
    tac_norm = tactic_id.strip().upper() if tactic_id else ""
    cat_norm = _normalize_category(category) if category else ""

    scored: list[tuple[float, dict[str, Any]]] = []
    for rec in TTPS_CATALOG:
        if tac_norm and rec["tactic_id"] != tac_norm:
            continue
        if cat_norm and rec["category"] != cat_norm:
            continue
        score = 0.0
        if q_l and q_l in rec["title"].lower():
            score += 5.0
        title_toks = set(_TOKEN_RX.findall(rec["title"].lower()))
        body_toks = set(_TOKEN_RX.findall(f"{rec['objective']} {rec['procedure']}".lower()))
        score += 2.0 * len(q_toks & title_toks)
        score += 0.8 * len(q_toks & body_toks)
        score += 1.0 * len(q_toks & {t.lower() for t in rec["tool_names"]})
        if score > 0.0:
            scored.append((round(score, 3), rec))
    scored.sort(key=lambda x: (-x[0], x[1]["ttp_id"]))
    results: list[dict[str, Any]] = []
    for score, rec in scored[: max(1, limit)]:
        item = dict(rec)
        item["match_score"] = score
        results.append(item)
    return results


def get_technique(technique_id: str) -> dict[str, Any] | None:
    """Return a technical analysis technique by canonical ID (`TEC-0001`)."""
    return TECHNIQUE_BY_ID.get(str(technique_id or "").strip().upper())


def list_techniques(
    *,
    category: str | None = None,
    tactic_id: str | None = None,
    limit: int | None = None,
) -> list[dict[str, Any]]:
    """Filter technical analysis techniques by category and/or tactic ID."""
    cat_norm = _normalize_category(category) if category else ""
    tac_norm = tactic_id.strip().upper() if tactic_id else ""
    out: list[dict[str, Any]] = []
    for rec in TECHNIQUES_CATALOG:
        if cat_norm and rec["category"] != cat_norm:
            continue
        if tac_norm and rec["tactic_id"] != tac_norm:
            continue
        out.append(rec)
        if limit is not None and len(out) >= limit:
            break
    return out


def search_techniques(
    query: str,
    *,
    category: str | None = None,
    tactic_id: str | None = None,
    limit: int = 10,
) -> list[dict[str, Any]]:
    """Keyword-rank technical analysis techniques matching a query."""
    q_l = str(query or "").lower()
    q_toks = set(_TOKEN_RX.findall(q_l))
    cat_norm = _normalize_category(category) if category else ""
    tac_norm = tactic_id.strip().upper() if tactic_id else ""

    scored: list[tuple[float, dict[str, Any]]] = []
    for rec in TECHNIQUES_CATALOG:
        if cat_norm and rec["category"] != cat_norm:
            continue
        if tac_norm and rec["tactic_id"] != tac_norm:
            continue
        score = 0.0
        if q_l and q_l in rec["title"].lower():
            score += 5.0
        title_toks = set(_TOKEN_RX.findall(rec["title"].lower()))
        body_toks = set(_TOKEN_RX.findall(f"{rec['description']} {rec['expected_signals']}".lower()))
        score += 2.0 * len(q_toks & title_toks)
        score += 0.8 * len(q_toks & body_toks)
        score += 1.0 * len(q_toks & {t.lower() for t in rec["tool_names"]})
        if score > 0.0:
            scored.append((round(score, 3), rec))
    scored.sort(key=lambda x: (-x[0], x[1]["technique_id"]))
    results: list[dict[str, Any]] = []
    for score, rec in scored[: max(1, limit)]:
        item = dict(rec)
        item["match_score"] = score
        results.append(item)
    return results


def resolve_taxonomy_chain(id_or_query: str) -> dict[str, Any]:
    """Resolve any canonical ID (`TAC-*`, `TTP-*`, `TEC-*`, `MTH-*`, `SKL-*`, `PB-*`)
    or free-text query into its linked educational taxonomy chain.
    """
    raw = str(id_or_query or "").strip()
    up = raw.upper()

    tactic: dict[str, Any] | None = None
    ttps: list[dict[str, Any]] = []
    techniques: list[dict[str, Any]] = []
    methodologies: list[dict[str, Any]] = []
    skills: list[dict[str, Any]] = []
    playbooks: list[dict[str, Any]] = []

    if up in TACTIC_BY_ID:
        tactic = TACTIC_BY_ID[up]
        ttps = list_ttps(tactic_id=up, limit=5)
        techniques = list_techniques(tactic_id=up, limit=5)
    elif up in TTP_BY_ID:
        t_rec = TTP_BY_ID[up]
        tactic = TACTIC_BY_ID.get(t_rec["tactic_id"])
        ttps = [t_rec]
        techniques = [TECHNIQUE_BY_ID[tid] for tid in t_rec["technique_ids"] if tid in TECHNIQUE_BY_ID]
        methodologies = [METHODOLOGY_BY_ID[mid] for mid in t_rec["methodology_ids"] if mid in METHODOLOGY_BY_ID]
        skills = [SKILL_BY_ID[sid] for sid in t_rec["skill_ids"] if sid in SKILL_BY_ID]
    elif up in TECHNIQUE_BY_ID:
        tec = TECHNIQUE_BY_ID[up]
        tactic = TACTIC_BY_ID.get(tec["tactic_id"])
        techniques = [tec]
        ttps = [TTP_BY_ID[tid] for tid in tec["ttp_ids"] if tid in TTP_BY_ID]
        skills = [SKILL_BY_ID[sid] for sid in tec["skill_ids"] if sid in SKILL_BY_ID]
    elif up in METHODOLOGY_BY_ID:
        m = METHODOLOGY_BY_ID[up]
        methodologies = [m]
        skills = [SKILL_BY_ID[sid] for sid in m["skill_ids"] if sid in SKILL_BY_ID]
        ttps = [t for t in TTPS_CATALOG if up in t["methodology_ids"]][:3]
        if not ttps:
            ttps = list_ttps(category=m["category"], limit=3)
        if ttps:
            tactic = TACTIC_BY_ID.get(ttps[0]["tactic_id"])
    elif up in SKILL_BY_ID:
        s = SKILL_BY_ID[up]
        skills = [s]
        methodologies = [m for m in METHODOLOGY_CATALOG if up in m["skill_ids"]][:3]
        ttps = [t for t in TTPS_CATALOG if up in t["skill_ids"]][:3]
        if not ttps:
            ttps = list_ttps(category=s["category"], limit=3)
        techniques = [tc for tc in TECHNIQUES_CATALOG if up in tc["skill_ids"]][:3]
        if ttps:
            tactic = TACTIC_BY_ID.get(ttps[0]["tactic_id"])
    elif up in PLAYBOOK_BY_ID:
        pb = PLAYBOOK_BY_ID[up]
        playbooks = [pb]
        ttps = [TTP_BY_ID[tid] for tid in pb.get("ttp_ids", []) if tid in TTP_BY_ID]
        methodologies = [METHODOLOGY_BY_ID[mid] for mid in pb["methodology_ids"] if mid in METHODOLOGY_BY_ID]
        skills = [SKILL_BY_ID[sid] for sid in pb["skill_ids"] if sid in SKILL_BY_ID][:6]
        if ttps:
            tactic = TACTIC_BY_ID.get(ttps[0]["tactic_id"])
    else:
        ttps = search_ttps(raw, limit=3)
        techniques = search_techniques(raw, limit=3)
        if not ttps and techniques:
            ttps = [TTP_BY_ID[tid] for tid in techniques[0]["ttp_ids"] if tid in TTP_BY_ID]
        if ttps:
            tactic = TACTIC_BY_ID.get(ttps[0]["tactic_id"])

    # Backfill methodologies, skills, and playbooks if partial.
    if not methodologies and ttps:
        m_seen: set[str] = set()
        for t_rec in ttps:
            for mid in t_rec["methodology_ids"]:
                if mid in METHODOLOGY_BY_ID and mid not in m_seen:
                    m_seen.add(mid)
                    methodologies.append(METHODOLOGY_BY_ID[mid])
    if not techniques and ttps:
        tc_seen: set[str] = set()
        for t_rec in ttps:
            for tid in t_rec["technique_ids"]:
                if tid in TECHNIQUE_BY_ID and tid not in tc_seen:
                    tc_seen.add(tid)
                    techniques.append(TECHNIQUE_BY_ID[tid])
    if not skills:
        s_seen: set[str] = set()
        for src in (*ttps, *techniques, *methodologies):
            for sid in src.get("skill_ids", []):
                if sid in SKILL_BY_ID and sid not in s_seen:
                    s_seen.add(sid)
                    skills.append(SKILL_BY_ID[sid])
                    if len(skills) >= 6:
                        break
    if not playbooks:
        m_ids = {m["methodology_id"] for m in methodologies}
        t_ids = {t["ttp_id"] for t in ttps}
        for pb in PLAYBOOKS:
            if (m_ids & set(pb["methodology_ids"])) or (t_ids & set(pb.get("ttp_ids", []))):
                playbooks.append(pb)
                if len(playbooks) >= 3:
                    break

    tool_names: list[str] = []
    for src in (*ttps, *techniques):
        for tool in src.get("tool_names", []):
            if tool not in tool_names:
                tool_names.append(tool)
    for m in methodologies:
        for tool in m.get("applicable_tools", []):
            if tool not in tool_names:
                tool_names.append(tool)

    return {
        "query": raw,
        "resolved": bool(tactic or ttps or techniques or methodologies or skills or playbooks),
        "tactic": tactic,
        "ttps": ttps,
        "techniques": techniques,
        "methodologies": methodologies,
        "skills": skills,
        "playbooks": playbooks,
        "tools": tool_names[:10],
    }


def taxonomy_stats() -> dict[str, Any]:
    """Return summary metrics across tactics, TTPs, and techniques."""
    ttps_by_tactic: dict[str, int] = {}
    unique_ttp_titles = set()
    unique_ttp_procs = set()
    for rec in TTPS_CATALOG:
        ttps_by_tactic[rec["tactic_id"]] = ttps_by_tactic.get(rec["tactic_id"], 0) + 1
        unique_ttp_titles.add(rec["title"])
        unique_ttp_procs.add(rec["procedure"])

    tecs_by_cat: dict[str, int] = {}
    unique_tec_titles = set()
    unique_tec_descs = set()
    for rec in TECHNIQUES_CATALOG:
        tecs_by_cat[rec["category"]] = tecs_by_cat.get(rec["category"], 0) + 1
        unique_tec_titles.add(rec["title"])
        unique_tec_descs.add(rec["description"])

    return {
        "total_tactics": len(TACTICS),
        "total_ttps": len(TTPS_CATALOG),
        "unique_ttp_ids": len(TTP_BY_ID),
        "unique_ttp_titles": len(unique_ttp_titles),
        "unique_ttp_procedures": len(unique_ttp_procs),
        "total_techniques": len(TECHNIQUES_CATALOG),
        "unique_technique_ids": len(TECHNIQUE_BY_ID),
        "unique_technique_titles": len(unique_tec_titles),
        "unique_technique_descriptions": len(unique_tec_descs),
        "ttps_by_tactic": ttps_by_tactic,
        "techniques_by_category": tecs_by_cat,
        "taxonomy_layers": list(TAXONOMY_DEFINITIONS.keys()),
    }
