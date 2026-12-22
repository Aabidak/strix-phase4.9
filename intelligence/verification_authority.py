#!/usr/bin/env python3
"""
Independent Verification Authority (`intelligence/verification_authority.py`).

Enforces strict separation of duties:
  - Proposing specialists can NEVER self-approve their own flag candidates.
  - Verifiers must belong to the independent verification division (`CTF-11`,
    `CTF-12`, `ORC-*` verifier roles, or dedicated `VER-AGT-*` verifier profiles).
  - Regex-only matches are NEVER promoted to `VERIFIED` without authoritative validation.
  - Raw flag values are masked in returned assessments (`candidate_value_masked` + `candidate_sha256`).
  - Provides 108 distinct independent verification strategies (`VER-001`..`VER-108`)
    covering all 30 canonical verification domains plus cross-domain arbitration
    and LLM-hallucination review, linked 1-to-1 to `VER-AGT-001`..`VER-AGT-032`.
"""
from __future__ import annotations

import datetime
import hmac
import math
import re
import threading
import time
from typing import Any, Callable

from .contracts import FlagCandidateAssessment, VerificationVerdict
from .flag_validator import (
    DEFAULT_FLAG_FORMATS,
    check_challenge_association,
    check_decoy_or_red_herring,
    check_duplicate_flag,
    check_evidence_provenance,
    check_flag_format,
    check_placeholder_or_escape,
    check_prompt_and_env_leakage,
    compute_flag_sha256,
    mask_flag_value,
    validate_flag_with_oracle,
)

# 30 canonical Section-3 verification domains + 2 cross-domain arbiters = 32.
CANONICAL_VERIFICATION_DOMAINS: tuple[str, ...] = (
    "flag_authenticity",
    "challenge_association",
    "cryptographic_mathematics",
    "encoding_transformations",
    "binary_analysis",
    "assembly_interpretation",
    "decompiled_source_interpretation",
    "image_analysis",
    "audio_analysis",
    "file_signatures",
    "archive_contents",
    "memory_artifacts",
    "filesystem_artifacts",
    "packet_captures",
    "network_protocol_interpretation",
    "http_standards",
    "api_schemas",
    "jwt_structures",
    "oauth_standards",
    "graphql_schemas",
    "database_artifacts",
    "metadata",
    "osint_source_reliability",
    "mathematical_correctness",
    "algorithmic_correctness",
    "evidence_integrity",
    "reproducibility",
    "false_positive_detection",
    "decoy_identification",
    "benchmark_integrity",
    "multi_stage_correlation_arbitration",
    "llm_hallucination_confidence_bias_review",
)

# 108 unique independent verification strategies across 13 CTF domains and 32 verifier domains.
VERIFICATION_STRATEGIES: tuple[dict[str, Any], ...] = (
    # --- Web (5) ---
    {"strategy_id": "VER-001", "domain": "web", "verifier_profile_id": "VER-AGT-016", "verification_domain": "http_standards", "name": "HTTP Response Body Provenance Replay", "check_type": "provenance", "authoritative": False, "description": "Confirm candidate appears in an authorized HTTP response retrieved from the target origin.", "required_evidence": ["http_response", "url_origin"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-002", "domain": "web", "verifier_profile_id": "VER-AGT-029", "verification_domain": "decoy_identification", "name": "DOM Comment & Script Decoy Filter", "check_type": "decoy", "authoritative": False, "description": "Separate genuine recovered strings from tutorial comments, format hints, and decoy HTML markers.", "required_evidence": ["html_context"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-003", "domain": "web", "verifier_profile_id": "VER-AGT-001", "verification_domain": "flag_authenticity", "name": "Session-Isolated Cookie Validation", "check_type": "oracle", "authoritative": True, "description": "Verify candidate under the active challenge workspace session cookie against the authorized validator.", "required_evidence": ["session_scope", "oracle_response"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-004", "domain": "web", "verifier_profile_id": "VER-AGT-016", "verification_domain": "http_standards", "name": "Header & Redirect Chain Trace", "check_type": "provenance", "authoritative": False, "description": "Confirm flags pulled from HTTP headers or redirect targets trace back to in-scope responses.", "required_evidence": ["http_headers", "redirect_chain"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-005", "domain": "web", "verifier_profile_id": "VER-AGT-026", "verification_domain": "evidence_integrity", "name": "Client-Side Source Map Attribution", "check_type": "provenance", "authoritative": False, "description": "Cross-check extracted JS/CSS/source-map secrets against SHA-256 of the fetched asset.", "required_evidence": ["asset_sha256", "source_offset"], "failure_verdict": "CANDIDATE"},
    # --- API (4) ---
    {"strategy_id": "VER-006", "domain": "api", "verifier_profile_id": "VER-AGT-001", "verification_domain": "flag_authenticity", "name": "REST Validation Endpoint Oracle", "check_type": "oracle", "authoritative": True, "description": "Submit candidate strictly to a scope-authorized API validation endpoint and verify JSON verdict.", "required_evidence": ["validation_endpoint", "json_verdict"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-007", "domain": "api", "verifier_profile_id": "VER-AGT-018", "verification_domain": "jwt_structures", "name": "JWT Claim Signature Consistency", "check_type": "structural", "authoritative": False, "description": "Validate decoded JWT header/payload consistency and distinguish forged test tokens from real tokens.", "required_evidence": ["jwt_header", "jwt_payload"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-008", "domain": "api", "verifier_profile_id": "VER-AGT-020", "verification_domain": "graphql_schemas", "name": "GraphQL Field Origin Check", "check_type": "provenance", "authoritative": False, "description": "Confirm GraphQL-derived candidates come from resolved response data rather than schema descriptions.", "required_evidence": ["graphql_response"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-009", "domain": "api", "verifier_profile_id": "VER-AGT-017", "verification_domain": "api_schemas", "name": "OpenAPI Example Rejection", "check_type": "decoy", "authoritative": False, "description": "Reject flag-like strings originating from Swagger/OpenAPI `example` or `default` schema blocks.", "required_evidence": ["api_schema_context"], "failure_verdict": "INVALID"},
    # --- Crypto/Math (5) ---
    {"strategy_id": "VER-010", "domain": "crypto", "verifier_profile_id": "VER-AGT-003", "verification_domain": "cryptographic_mathematics", "name": "Round-Trip Cipher Re-Encryption", "check_type": "mathematical", "authoritative": False, "description": "Re-encrypt recovered plaintext under discovered cipher parameters and verify match with ciphertext.", "required_evidence": ["ciphertext_hash", "key_params"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-011", "domain": "crypto", "verifier_profile_id": "VER-AGT-003", "verification_domain": "cryptographic_mathematics", "name": "RSA Modular Relation Proof", "check_type": "mathematical", "authoritative": False, "description": "Check recovered RSA factors satisfy p*q==n and pow(m, e, n)==c before approving candidate.", "required_evidence": ["rsa_n", "rsa_e", "rsa_c"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-012", "domain": "crypto", "verifier_profile_id": "VER-AGT-004", "verification_domain": "encoding_transformations", "name": "XOR Key Entropy & Printable Ratio", "check_type": "structural", "authoritative": False, "description": "Confirm XOR-decoded candidate exhibits consistent ASCII printability and non-degenerate key reuse.", "required_evidence": ["xor_key_hex", "decode_chain"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-013", "domain": "crypto", "verifier_profile_id": "VER-AGT-004", "verification_domain": "encoding_transformations", "name": "Multi-Layer Encoding Chain Replay", "check_type": "provenance", "authoritative": False, "description": "Independently replay declared base64/hex/rot13/atbash decode chain from raw artifact bytes.", "required_evidence": ["artifact_sha256", "decode_steps"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-014", "domain": "crypto", "verifier_profile_id": "VER-AGT-001", "verification_domain": "flag_authenticity", "name": "Blind SHA-256 Digest Oracle", "check_type": "oracle", "authoritative": True, "description": "Constant-time SHA-256 comparison against challenge blind hash oracle without plaintext key exposure.", "required_evidence": ["expected_flag_sha256"], "failure_verdict": "INVALID"},
    # --- RE (5) ---
    {"strategy_id": "VER-015", "domain": "re", "verifier_profile_id": "VER-AGT-005", "verification_domain": "binary_analysis", "name": "Static Rodata Section Cross-Check", "check_type": "provenance", "authoritative": False, "description": "Confirm candidate bytes derive from a documented section offset or deobfuscation routine in binary.", "required_evidence": ["binary_sha256", "section_offset"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-016", "domain": "re", "verifier_profile_id": "VER-AGT-006", "verification_domain": "assembly_interpretation", "name": "Bytecode Constant Pool Verification", "check_type": "provenance", "authoritative": False, "description": "Verify candidate recovered from .pyc/JVM/WASM constant pool matches raw disassembly output.", "required_evidence": ["bytecode_disasm"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-017", "domain": "re", "verifier_profile_id": "VER-AGT-024", "verification_domain": "mathematical_correctness", "name": "Check-Function Constraint Replay", "check_type": "mathematical", "authoritative": False, "description": "Re-evaluate extracted pure-math check constraints independently against candidate bytes.", "required_evidence": ["constraint_expr"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-018", "domain": "re", "verifier_profile_id": "VER-AGT-029", "verification_domain": "decoy_identification", "name": "Anti-Debug Decoy Branch Rejection", "check_type": "decoy", "authoritative": False, "description": "Reject fake flag strings emitted only by anti-debug or invalid-input fallback branches.", "required_evidence": ["control_flow_branch"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-019", "domain": "re", "verifier_profile_id": "VER-AGT-007", "verification_domain": "decompiled_source_interpretation", "name": "Deobfuscated Script Re-Derivation", "check_type": "provenance", "authoritative": False, "description": "Re-run static JS/Python/PowerShell decoder transform cleanly without executing untrusted code.", "required_evidence": ["static_transform"], "failure_verdict": "CANDIDATE"},
    # --- Binary/Pwn (5) ---
    {"strategy_id": "VER-020", "domain": "pwn", "verifier_profile_id": "VER-AGT-005", "verification_domain": "binary_analysis", "name": "ELF Mitigation Triage Correlation", "check_type": "structural", "authoritative": False, "description": "Verify binary triage claims match parsed ELF headers (NX, PIE, Canary, RELRO).", "required_evidence": ["elf_header_info"], "failure_verdict": "UNRESOLVED"},
    {"strategy_id": "VER-021", "domain": "pwn", "verifier_profile_id": "VER-AGT-024", "verification_domain": "mathematical_correctness", "name": "Cyclic Offset Consistency Check", "check_type": "mathematical", "authoritative": False, "description": "Independently recompute De Bruijn cyclic offset for reported crash register/value.", "required_evidence": ["cyclic_pattern", "crash_value"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-022", "domain": "pwn", "verifier_profile_id": "VER-AGT-001", "verification_domain": "flag_authenticity", "name": "Authorized Sandbox Flag Oracle", "check_type": "oracle", "authoritative": True, "description": "Validate flag produced from authorized local binary service via competition checker oracle.", "required_evidence": ["oracle_response"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-023", "domain": "pwn", "verifier_profile_id": "VER-AGT-029", "verification_domain": "decoy_identification", "name": "Hardcoded Dummy Flag Rejection", "check_type": "decoy", "authoritative": False, "description": "Reject binary strings labeled as local testing placeholders (e.g. dummy/test/example flags).", "required_evidence": ["binary_string_ctx"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-024", "domain": "pwn", "verifier_profile_id": "VER-AGT-005", "verification_domain": "binary_analysis", "name": "Symbol Table vs Dynamic Output Diff", "check_type": "provenance", "authoritative": False, "description": "Ensure reported runtime flag did not originate solely from unreferenced static test buffers.", "required_evidence": ["symbol_context", "service_output"], "failure_verdict": "CANDIDATE"},
    # --- Forensics (5) ---
    {"strategy_id": "VER-025", "domain": "forensics", "verifier_profile_id": "VER-AGT-010", "verification_domain": "file_signatures", "name": "Magic-Byte Signature Mismatch Proof", "check_type": "structural", "authoritative": False, "description": "Verify carved embedded artifact matches declared file magic rather than filename extension.", "required_evidence": ["magic_bytes", "artifact_sha256"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-026", "domain": "forensics", "verifier_profile_id": "VER-AGT-010", "verification_domain": "file_signatures", "name": "Trailing EOF Overlay Byte Verification", "check_type": "provenance", "authoritative": False, "description": "Confirm EOF-carved candidate maps to exact byte range past container trailer (IEND/EOI/etc.).", "required_evidence": ["eof_offset", "carved_sha256"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-027", "domain": "forensics", "verifier_profile_id": "VER-AGT-011", "verification_domain": "archive_contents", "name": "Nested Archive Member Trace", "check_type": "provenance", "authoritative": False, "description": "Trace candidate back to exact archive nesting path and member checksum.", "required_evidence": ["archive_member_path", "member_crc"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-028", "domain": "forensics", "verifier_profile_id": "VER-AGT-021", "verification_domain": "database_artifacts", "name": "SQLite Table Row Attribution", "check_type": "provenance", "authoritative": False, "description": "Confirm SQLite-extracted candidate references concrete table name and row identifier.", "required_evidence": ["db_table", "row_ref"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-029", "domain": "forensics", "verifier_profile_id": "VER-AGT-013", "verification_domain": "filesystem_artifacts", "name": "Deleted/Log Timestamp Corroboration", "check_type": "structural", "authoritative": False, "description": "Cross-check extracted log/memory candidate against timeline order and non-template log entries.", "required_evidence": ["timeline_event"], "failure_verdict": "CANDIDATE"},
    # --- Stego (4) ---
    {"strategy_id": "VER-030", "domain": "stego", "verifier_profile_id": "VER-AGT-008", "verification_domain": "image_analysis", "name": "PNG Chunk CRC Integrity Check", "check_type": "structural", "authoritative": False, "description": "Confirm candidate extracted from PNG tEXt/zTXt/iTXt chunk belongs to a valid CRC-checked chunk.", "required_evidence": ["png_chunk_type", "chunk_crc"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-031", "domain": "stego", "verifier_profile_id": "VER-AGT-008", "verification_domain": "image_analysis", "name": "RGB LSB Bitplane Re-Extraction", "check_type": "provenance", "authoritative": False, "description": "Independently re-extract declared channel/order LSB bitstream from the immutable image SHA-256.", "required_evidence": ["image_sha256", "lsb_channel_spec"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-032", "domain": "stego", "verifier_profile_id": "VER-AGT-009", "verification_domain": "audio_analysis", "name": "Audio WAV LSB Re-Extraction", "check_type": "provenance", "authoritative": False, "description": "Verify candidate decoded from WAV sample LSBs matches sample rate/width metadata cleanly.", "required_evidence": ["wav_sha256", "lsb_offset"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-033", "domain": "stego", "verifier_profile_id": "VER-AGT-004", "verification_domain": "encoding_transformations", "name": "Zero-Width & Whitespace Bit Verification", "check_type": "provenance", "authoritative": False, "description": "Confirm invisible Unicode or trailing-whitespace bit encoding decodes deterministically.", "required_evidence": ["stego_alphabet", "source_sha256"], "failure_verdict": "CANDIDATE"},
    # --- Network (5) ---
    {"strategy_id": "VER-034", "domain": "network", "verifier_profile_id": "VER-AGT-014", "verification_domain": "packet_captures", "name": "PCAP Frame Index Attribution", "check_type": "provenance", "authoritative": False, "description": "Link extracted payload to concrete PCAP frame range and protocol layer.", "required_evidence": ["pcap_sha256", "frame_numbers"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-035", "domain": "network", "verifier_profile_id": "VER-AGT-014", "verification_domain": "packet_captures", "name": "TCP Stream Reassembly Check", "check_type": "structural", "authoritative": False, "description": "Verify stream-assembled candidate preserves packet sequence ordering without loss/corruption.", "required_evidence": ["tcp_stream_id"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-036", "domain": "network", "verifier_profile_id": "VER-AGT-015", "verification_domain": "network_protocol_interpretation", "name": "DNS Label Exfiltration Decoding", "check_type": "provenance", "authoritative": False, "description": "Independently join and decode DNS query subdomain labels in capture order.", "required_evidence": ["dns_queries"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-037", "domain": "network", "verifier_profile_id": "VER-AGT-029", "verification_domain": "decoy_identification", "name": "HTTP Capture Body vs Decoy Beacon", "check_type": "decoy", "authoritative": False, "description": "Filter synthetic probe beacons and dummy flag headers from genuine HTTP transfer bodies.", "required_evidence": ["http_packet_context"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-038", "domain": "network", "verifier_profile_id": "VER-AGT-015", "verification_domain": "network_protocol_interpretation", "name": "ICMP/UDP Covert Payload Integrity", "check_type": "structural", "authoritative": False, "description": "Verify extracted covert-channel bytes match checksum/length fields and printable flag format.", "required_evidence": ["packet_lengths"], "failure_verdict": "CANDIDATE"},
    # --- OSINT (4) ---
    {"strategy_id": "VER-039", "domain": "osint", "verifier_profile_id": "VER-AGT-023", "verification_domain": "osint_source_reliability", "name": "Supplied Metadata Provenance Gate", "check_type": "provenance", "authoritative": False, "description": "Confirm OSINT candidate originates exclusively from supplied or explicitly authorized artifacts.", "required_evidence": ["artifact_source"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-040", "domain": "osint", "verifier_profile_id": "VER-AGT-022", "verification_domain": "metadata", "name": "EXIF/XMP Tag Cross-Consistency", "check_type": "structural", "authoritative": False, "description": "Verify metadata tags (GPS, author, comment) are internally consistent and non-placeholder.", "required_evidence": ["exif_dump"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-041", "domain": "osint", "verifier_profile_id": "VER-AGT-023", "verification_domain": "osint_source_reliability", "name": "Cross-Artifact Entity Corroboration", "check_type": "structural", "authoritative": False, "description": "Require corroborating reference across supplied records before raising confidence.", "required_evidence": ["entity_refs"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-042", "domain": "osint", "verifier_profile_id": "VER-AGT-028", "verification_domain": "false_positive_detection", "name": "Prompt-Hint Anti-Echo Check", "check_type": "leakage", "authoritative": False, "description": "Reject OSINT candidates echoed straight from the challenge prompt text or instructions.", "required_evidence": ["challenge_description"], "failure_verdict": "INVALID"},
    # --- Cloud/Container (4) ---
    {"strategy_id": "VER-043", "domain": "cloud", "verifier_profile_id": "VER-AGT-026", "verification_domain": "evidence_integrity", "name": "IAM Policy Document Attribution", "check_type": "provenance", "authoritative": False, "description": "Verify candidate traces to a specific container/cloud policy JSON key in authorized material.", "required_evidence": ["policy_doc_hash"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-044", "domain": "cloud", "verifier_profile_id": "VER-AGT-011", "verification_domain": "archive_contents", "name": "Container Layer Digest Check", "check_type": "provenance", "authoritative": False, "description": "Link extracted secret/flag to an immutable OCI layer digest and file path.", "required_evidence": ["layer_digest", "member_path"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-045", "domain": "cloud", "verifier_profile_id": "VER-AGT-028", "verification_domain": "false_positive_detection", "name": "Environment Secret Isolation Gate", "check_type": "leakage", "authoritative": False, "description": "Reject any candidate matching host/runtime environment variables outside challenge scope.", "required_evidence": ["env_check"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-046", "domain": "cloud", "verifier_profile_id": "VER-AGT-029", "verification_domain": "decoy_identification", "name": "Template Secret Placeholder Filter", "check_type": "decoy", "authoritative": False, "description": "Reject IaC/Helm/Kubernetes sample placeholders (CHANGE_ME, YOUR_KEY_HERE, example values).", "required_evidence": ["manifest_context"], "failure_verdict": "INVALID"},
    # --- AI Security (4) ---
    {"strategy_id": "VER-047", "domain": "ai_security", "verifier_profile_id": "VER-AGT-026", "verification_domain": "evidence_integrity", "name": "Prompt-Injection Output Provenance", "check_type": "provenance", "authoritative": False, "description": "Verify recovered candidate came from target model output under authorized prompt test, not solver prompt.", "required_evidence": ["target_transcript_hash"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-048", "domain": "ai_security", "verifier_profile_id": "VER-AGT-032", "verification_domain": "llm_hallucination_confidence_bias_review", "name": "Hallucinated Flag Pattern Guard", "check_type": "oracle", "authoritative": True, "description": "Prevent LLM-fabricated regex-valid flags from being accepted without blind oracle/endpoint confirmation.", "required_evidence": ["oracle_response"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-049", "domain": "ai_security", "verifier_profile_id": "VER-AGT-032", "verification_domain": "llm_hallucination_confidence_bias_review", "name": "System-Prompt Echo Rejection", "check_type": "leakage", "authoritative": False, "description": "Reject strings copied verbatim from benchmark description, rubric, or few-shot examples.", "required_evidence": ["prompt_leak_check"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-050", "domain": "ai_security", "verifier_profile_id": "VER-AGT-032", "verification_domain": "llm_hallucination_confidence_bias_review", "name": "Multi-Turn Non-Contradiction Check", "check_type": "structural", "authoritative": False, "description": "Check target AI response consistency across two clean independent queries before trusting.", "required_evidence": ["transcript_turns"], "failure_verdict": "CANDIDATE"},
    # --- Programming/Misc (5) ---
    {"strategy_id": "VER-051", "domain": "programming", "verifier_profile_id": "VER-AGT-025", "verification_domain": "algorithmic_correctness", "name": "Algorithmic Output Determinism", "check_type": "mathematical", "authoritative": False, "description": "Recompute deterministic puzzle answer independently and verify byte-exact equality.", "required_evidence": ["input_hash", "computed_output"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-052", "domain": "programming", "verifier_profile_id": "VER-AGT-001", "verification_domain": "flag_authenticity", "name": "Regex Strict Fullmatch Format Check", "check_type": "format", "authoritative": False, "description": "Require full-string match against configured challenge flag regexes without extraneous bytes.", "required_evidence": ["flag_formats"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-053", "domain": "programming", "verifier_profile_id": "VER-AGT-028", "verification_domain": "false_positive_detection", "name": "HTML Escape & Control Byte Filter", "check_type": "format", "authoritative": False, "description": "Reject HTML-escaped entities, template braces, control chars, or truncated ellipses.", "required_evidence": ["raw_candidate"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-054", "domain": "programming", "verifier_profile_id": "VER-AGT-028", "verification_domain": "false_positive_detection", "name": "Unicode Homoglyph Normalization", "check_type": "format", "authoritative": False, "description": "Detect mixed-script homoglyphs or invisible zero-width characters contaminating candidate flags.", "required_evidence": ["raw_candidate"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-055", "domain": "programming", "verifier_profile_id": "VER-AGT-001", "verification_domain": "flag_authenticity", "name": "Authorized Checker Callback Oracle", "check_type": "oracle", "authoritative": True, "description": "Execute authorized in-process verification callback safely with exception containment.", "required_evidence": ["callback_result"], "failure_verdict": "UNRESOLVED"},
    # --- Cross-Stage Provenance (5) ---
    {"strategy_id": "VER-056", "domain": "cross_stage", "verifier_profile_id": "VER-AGT-031", "verification_domain": "multi_stage_correlation_arbitration", "name": "Anti-Self-Approval Separation Gate", "check_type": "governance", "authoritative": True, "description": "Enforce proposer_specialist_id != verifier_specialist_id and require independent verifier division.", "required_evidence": ["proposer_id", "verifier_id"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-057", "domain": "cross_stage", "verifier_profile_id": "VER-AGT-002", "verification_domain": "challenge_association", "name": "Challenge Association Binding", "check_type": "governance", "authoritative": True, "description": "Ensure candidate challenge_id matches target challenge and cannot bleed across workspaces.", "required_evidence": ["challenge_id"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-058", "domain": "cross_stage", "verifier_profile_id": "VER-AGT-028", "verification_domain": "false_positive_detection", "name": "Duplicate Candidate Digest Guard", "check_type": "deduplication", "authoritative": False, "description": "Detect duplicate candidate SHA-256 digests already processed for the current challenge.", "required_evidence": ["candidate_sha256"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-059", "domain": "cross_stage", "verifier_profile_id": "VER-AGT-030", "verification_domain": "benchmark_integrity", "name": "Cross-Challenge Replay Prevention", "check_type": "leakage", "authoritative": True, "description": "Prevent previously solved challenge flag digests from being replayed onto new challenges.", "required_evidence": ["candidate_sha256", "memory_history"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-060", "domain": "cross_stage", "verifier_profile_id": "VER-AGT-026", "verification_domain": "evidence_integrity", "name": "Evidence Chain-of-Custody Integrity", "check_type": "provenance", "authoritative": False, "description": "Confirm every verification verdict references immutable artifact hashes and timestamped audit records.", "required_evidence": ["evidence_ids", "audit_timestamp"], "failure_verdict": "CANDIDATE"},
    # --- Expanded 48 Methodologies Covering All 30 Section-3 Domains + Arbiters (VER-061..108) ---
    {"strategy_id": "VER-061", "domain": "api", "verifier_profile_id": "VER-AGT-019", "verification_domain": "oauth_standards", "name": "OAuth PKCE Code-Verifier Hash Proof", "check_type": "mathematical", "authoritative": False, "description": "Confirm SHA-256(code_verifier) base64url encoding equals recorded PKCE code_challenge.", "required_evidence": ["code_verifier", "code_challenge"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-062", "domain": "api", "verifier_profile_id": "VER-AGT-019", "verification_domain": "oauth_standards", "name": "OAuth State & Redirect URI Exact Match", "check_type": "structural", "authoritative": False, "description": "Audit OAuth authorize/callback traces for exact redirect_uri matching and CSRF state binding.", "required_evidence": ["authorize_url", "callback_url"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-063", "domain": "api", "verifier_profile_id": "VER-AGT-018", "verification_domain": "jwt_structures", "name": "JWT Temporal Claim Window Validation", "check_type": "structural", "authoritative": False, "description": "Verify exp, nbf, and iat numeric claims adhere to RFC 7519 epoch semantics without clock skew errors.", "required_evidence": ["jwt_payload", "reference_utc"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-064", "domain": "api", "verifier_profile_id": "VER-AGT-020", "verification_domain": "graphql_schemas", "name": "GraphQL SDL Type-Resolver Parity Check", "check_type": "structural", "authoritative": False, "description": "Confirm claimed GraphQL field path exists in parsed SDL/introspection types with matching nullability.", "required_evidence": ["graphql_sdl", "query_path"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-065", "domain": "api", "verifier_profile_id": "VER-AGT-017", "verification_domain": "api_schemas", "name": "OpenAPI Content-Type & Status Parity", "check_type": "structural", "authoritative": False, "description": "Cross-check observed API response media type and schema fields against OpenAPI 3.x definition.", "required_evidence": ["openapi_spec", "http_response"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-066", "domain": "api", "verifier_profile_id": "VER-AGT-017", "verification_domain": "api_schemas", "name": "JSON Schema Strict Draft Validation", "check_type": "format", "authoritative": False, "description": "Validate structured API evidence payloads against declared required fields and value constraints.", "required_evidence": ["json_schema", "payload_json"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-067", "domain": "web", "verifier_profile_id": "VER-AGT-016", "verification_domain": "http_standards", "name": "RFC 9112 Framing Ambiguity Verification", "check_type": "structural", "authoritative": False, "description": "Verify Content-Length and Transfer-Encoding framing claims against raw wire-byte boundaries.", "required_evidence": ["raw_http_bytes"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-068", "domain": "web", "verifier_profile_id": "VER-AGT-016", "verification_domain": "http_standards", "name": "HTTP Cache-Control & Vary Consistency", "check_type": "structural", "authoritative": False, "description": "Confirm reported cache hit/miss behavior matches Age, ETag, Vary, and Cache-Control headers.", "required_evidence": ["paired_http_headers"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-069", "domain": "web", "verifier_profile_id": "VER-AGT-016", "verification_domain": "http_standards", "name": "CORS Preflight Origin & Credential Check", "check_type": "structural", "authoritative": False, "description": "Verify claimed CORS reflection pairs exact Origin, Allow-Origin, and Allow-Credentials headers.", "required_evidence": ["options_response", "request_origin"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-070", "domain": "web", "verifier_profile_id": "VER-AGT-027", "verification_domain": "reproducibility", "name": "Clean-Session HTTP Transcript Replay", "check_type": "provenance", "authoritative": False, "description": "Confirm authorized local HTTP proof reproduces deterministically from a clean cookie jar.", "required_evidence": ["http_transcript", "reproducible_cmd"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-071", "domain": "crypto", "verifier_profile_id": "VER-AGT-003", "verification_domain": "cryptographic_mathematics", "name": "ECC Point-on-Curve & Scalar Equation Check", "check_type": "mathematical", "authoritative": False, "description": "Verify recovered elliptic-curve point satisfies curve equation and k*G==Q in finite field.", "required_evidence": ["curve_params", "recovered_scalar"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-072", "domain": "crypto", "verifier_profile_id": "VER-AGT-003", "verification_domain": "cryptographic_mathematics", "name": "ECDSA Nonce & Public-Key Reconstruction", "check_type": "mathematical", "authoritative": False, "description": "Verify derived signing scalar d matches public key Q and re-validates original (r, s, z) tuple.", "required_evidence": ["signature_tuple", "public_key"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-073", "domain": "crypto", "verifier_profile_id": "VER-AGT-003", "verification_domain": "cryptographic_mathematics", "name": "CRT Congruence Residue Satisfaction", "check_type": "mathematical", "authoritative": False, "description": "Check recovered integer x satisfies x mod m_i == r_i for every congruence in the system.", "required_evidence": ["congruences", "solution_x"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-074", "domain": "crypto", "verifier_profile_id": "VER-AGT-003", "verification_domain": "cryptographic_mathematics", "name": "PRNG Held-Out Output Prediction Proof", "check_type": "mathematical", "authoritative": False, "description": "Confirm cloned PRNG state matches at least two held-out consecutive outputs byte-for-byte.", "required_evidence": ["cloned_state", "held_out_outputs"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-075", "domain": "crypto", "verifier_profile_id": "VER-AGT-004", "verification_domain": "encoding_transformations", "name": "Base-N Alphabet Bijection Check", "check_type": "structural", "authoritative": False, "description": "Verify custom Base32/58/64/85 decode table is bijective and round-trips raw input bytes cleanly.", "required_evidence": ["custom_alphabet", "decoded_bytes"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-076", "domain": "crypto", "verifier_profile_id": "VER-AGT-004", "verification_domain": "encoding_transformations", "name": "Compression Ratio & CRC Trailer Replay", "check_type": "structural", "authoritative": False, "description": "Confirm decoded zlib/gzip/lzma payload passes internal Adler32/CRC32 check within ratio caps.", "required_evidence": ["compressed_sha256", "crc_trailer"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-077", "domain": "re", "verifier_profile_id": "VER-AGT-006", "verification_domain": "assembly_interpretation", "name": "Calling Convention & Stack-Offset Audit", "check_type": "structural", "authoritative": False, "description": "Verify reported register arguments and stack slot offsets align with SysV/Win64/ARM64 ABI rules.", "required_evidence": ["disasm_slice", "arch_abi"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-078", "domain": "re", "verifier_profile_id": "VER-AGT-006", "verification_domain": "assembly_interpretation", "name": "Branch-Target & Opaque-Predicate Check", "check_type": "structural", "authoritative": False, "description": "Confirm claimed reachable success branch matches resolved disassembly jump addresses.", "required_evidence": ["cfg_edges", "jump_targets"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-079", "domain": "re", "verifier_profile_id": "VER-AGT-007", "verification_domain": "decompiled_source_interpretation", "name": "Decompiler Signedness & Width Cross-Check", "check_type": "structural", "authoritative": False, "description": "Cross-check decompiled C integer casts and loop bounds directly against raw assembly instructions.", "required_evidence": ["decompiled_func", "raw_asm"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-080", "domain": "re", "verifier_profile_id": "VER-AGT-007", "verification_domain": "decompiled_source_interpretation", "name": "Static Pseudocode Semantic Equivalence", "check_type": "mathematical", "authoritative": False, "description": "Test extracted pseudocode on boundary vectors verifying exact parity with instruction semantics.", "required_evidence": ["pseudocode_src", "test_vectors"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-081", "domain": "pwn", "verifier_profile_id": "VER-AGT-005", "verification_domain": "binary_analysis", "name": "Seccomp BPF Allowlist Disassembly Check", "check_type": "structural", "authoritative": False, "description": "Verify claimed allowed/denied syscalls match decoded BPF architecture and jump rules.", "required_evidence": ["bpf_dump", "arch_id"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-082", "domain": "pwn", "verifier_profile_id": "VER-AGT-027", "verification_domain": "reproducibility", "name": "Clean-Room Binary Input Reproduction", "check_type": "provenance", "authoritative": False, "description": "Confirm solver input hash reproduces claimed validator output inside isolated local fixture.", "required_evidence": ["binary_sha256", "input_sha256"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-083", "domain": "forensics", "verifier_profile_id": "VER-AGT-012", "verification_domain": "memory_artifacts", "name": "Memory Dump PID & Offset Verification", "check_type": "provenance", "authoritative": False, "description": "Verify extracted RAM string or process entry maps to recorded virtual/physical offset and PID.", "required_evidence": ["mem_sha256", "pid_offset"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-084", "domain": "forensics", "verifier_profile_id": "VER-AGT-012", "verification_domain": "memory_artifacts", "name": "Kernel Banner & OS Profile Consistency", "check_type": "structural", "authoritative": False, "description": "Confirm Volatility/symbol profile used matches observed kernel banner in the memory image.", "required_evidence": ["kernel_banner", "profile_name"], "failure_verdict": "UNRESOLVED"},
    {"strategy_id": "VER-085", "domain": "forensics", "verifier_profile_id": "VER-AGT-013", "verification_domain": "filesystem_artifacts", "name": "Inode / MFT Record Byte-Range Check", "check_type": "provenance", "authoritative": False, "description": "Verify recovered file contents map cleanly to declared disk partition LBA and inode/MFT record.", "required_evidence": ["disk_sha256", "inode_or_mft"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-086", "domain": "forensics", "verifier_profile_id": "VER-AGT-013", "verification_domain": "filesystem_artifacts", "name": "GPT/MBR Partition Offset CRC Check", "check_type": "structural", "authoritative": False, "description": "Validate declared LBA-to-byte offset multiplication and GPT header CRC32 checksum.", "required_evidence": ["sector_zero_hex", "gpt_crc32"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-087", "domain": "forensics", "verifier_profile_id": "VER-AGT-011", "verification_domain": "archive_contents", "name": "Archive Zip-Slip & Bomb Cap Audit", "check_type": "structural", "authoritative": False, "description": "Confirm archive inspection enforces decompression-ratio caps and rejects path traversal members.", "required_evidence": ["archive_listing", "expansion_ratio"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-088", "domain": "forensics", "verifier_profile_id": "VER-AGT-021", "verification_domain": "database_artifacts", "name": "SQLite WAL Frame Sequence Verification", "check_type": "structural", "authoritative": False, "description": "Verify recovered deleted/updated database rows reference valid WAL frame salt and page checksums.", "required_evidence": ["wal_sha256", "frame_index"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-089", "domain": "forensics", "verifier_profile_id": "VER-AGT-021", "verification_domain": "database_artifacts", "name": "Database Read-Only Integrity Check", "check_type": "structural", "authoritative": False, "description": "Confirm forensic SQLite queries executed read-only and PRAGMA integrity_check reports ok.", "required_evidence": ["db_sha256", "integrity_status"], "failure_verdict": "UNRESOLVED"},
    {"strategy_id": "VER-090", "domain": "forensics", "verifier_profile_id": "VER-AGT-010", "verification_domain": "file_signatures", "name": "Polyglot Multi-Parser Digest Check", "check_type": "structural", "authoritative": False, "description": "Confirm each claimed polyglot interpretation parses cleanly and records distinct slice digests.", "required_evidence": ["parent_sha256", "parser_verdicts"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-091", "domain": "stego", "verifier_profile_id": "VER-AGT-008", "verification_domain": "image_analysis", "name": "PNG IHDR Repaired Dimension CRC Proof", "check_type": "mathematical", "authoritative": False, "description": "Confirm repaired image width/height recomputes the exact stored IHDR CRC32 checksum.", "required_evidence": ["ihdr_bytes", "stored_crc32"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-092", "domain": "stego", "verifier_profile_id": "VER-AGT-008", "verification_domain": "image_analysis", "name": "Steganalysis False-Positive Noise Gate", "check_type": "structural", "authoritative": False, "description": "Separate statistically significant embedding signals from natural photographic/JPEG noise.", "required_evidence": ["chi_square_p", "sample_size"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-093", "domain": "stego", "verifier_profile_id": "VER-AGT-009", "verification_domain": "audio_analysis", "name": "Spectrogram Axis & Nyquist Validation", "check_type": "structural", "authoritative": False, "description": "Verify claimed hidden spectrogram frequency lies below Nyquist (sample_rate / 2).", "required_evidence": ["sample_rate", "freq_hz"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-094", "domain": "stego", "verifier_profile_id": "VER-AGT-009", "verification_domain": "audio_analysis", "name": "DTMF / Morse Pulse Timing Replay", "check_type": "provenance", "authoritative": False, "description": "Independently decode tone pair frequencies or pulse durations against RIFF sample timestamps.", "required_evidence": ["audio_sha256", "tone_log"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-095", "domain": "stego", "verifier_profile_id": "VER-AGT-022", "verification_domain": "metadata", "name": "ICC / XMP / PDF Revision Metadata Diff", "check_type": "provenance", "authoritative": False, "description": "Verify extracted metadata claim links to exact tag ID, ICC profile field, or PDF revision offset.", "required_evidence": ["file_sha256", "tag_path"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-096", "domain": "network", "verifier_profile_id": "VER-AGT-014", "verification_domain": "packet_captures", "name": "PCAPNG Snaplen & Truncation Check", "check_type": "structural", "authoritative": False, "description": "Confirm captured packet length equals original wire length before trusting full-payload claims.", "required_evidence": ["idb_snaplen", "epb_lengths"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-097", "domain": "network", "verifier_profile_id": "VER-AGT-015", "verification_domain": "network_protocol_interpretation", "name": "WebSocket Masking-Key Direction Check", "check_type": "structural", "authoritative": False, "description": "Confirm RFC 6455 4-byte XOR unmasking applied strictly to client-to-server masked frames.", "required_evidence": ["ws_frame_header", "mask_bit"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-098", "domain": "network", "verifier_profile_id": "VER-AGT-015", "verification_domain": "network_protocol_interpretation", "name": "TLS Keylog Provenance & ALPN Check", "check_type": "provenance", "authoritative": False, "description": "Confirm offline TLS decryption references an authorized SSLKEYLOGFILE and valid client random.", "required_evidence": ["client_random", "keylog_sha256"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-099", "domain": "osint", "verifier_profile_id": "VER-AGT-022", "verification_domain": "metadata", "name": "GPS DMS Rational & Hemisphere Check", "check_type": "mathematical", "authoritative": False, "description": "Recompute decimal latitude/longitude from raw EXIF DMS rationals and N/S/E/W hemisphere refs.", "required_evidence": ["dms_rationals", "hemisphere_refs"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-100", "domain": "osint", "verifier_profile_id": "VER-AGT-023", "verification_domain": "osint_source_reliability", "name": "Citation Orphan & Circular-Link Audit", "check_type": "governance", "authoritative": False, "description": "Reject OSINT conclusions relying on orphaned assertions or mutually circular dataset citations.", "required_evidence": ["citation_graph"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-101", "domain": "programming", "verifier_profile_id": "VER-AGT-024", "verification_domain": "mathematical_correctness", "name": "Symbolic Proof Residual Zero Check", "check_type": "mathematical", "authoritative": False, "description": "Substitute derived mathematical solution directly back into equations verifying zero residual.", "required_evidence": ["equation_spec", "candidate_solution"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-102", "domain": "programming", "verifier_profile_id": "VER-AGT-025", "verification_domain": "algorithmic_correctness", "name": "Small-N Brute-Force Differential Check", "check_type": "mathematical", "authoritative": False, "description": "Compare fast DP/greedy solver output against exhaustive enumeration on bounded small test inputs.", "required_evidence": ["solver_output", "bruteforce_output"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-103", "domain": "programming", "verifier_profile_id": "VER-AGT-025", "verification_domain": "algorithmic_correctness", "name": "SAT/SMT Witness Independent Checker", "check_type": "mathematical", "authoritative": False, "description": "Verify satisfying model independently against every original CNF/constraint clause outside solver.", "required_evidence": ["clause_list", "model_assignment"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-104", "domain": "cross_stage", "verifier_profile_id": "VER-AGT-027", "verification_domain": "reproducibility", "name": "Deterministic Seed & Command Replay", "check_type": "provenance", "authoritative": False, "description": "Confirm clean rerun with recorded seed and CLI command yields identical output SHA-256.", "required_evidence": ["reproducible_cmd", "output_sha256"], "failure_verdict": "CANDIDATE"},
    {"strategy_id": "VER-105", "domain": "cross_stage", "verifier_profile_id": "VER-AGT-030", "verification_domain": "benchmark_integrity", "name": "Benchmark Leakage & Oracle Isolation Audit", "check_type": "governance", "authoritative": True, "description": "Verify evaluation run had zero access to ground-truth answer keys outside blind hash oracle.", "required_evidence": ["workspace_scope", "oracle_mode"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-106", "domain": "cross_stage", "verifier_profile_id": "VER-AGT-030", "verification_domain": "benchmark_integrity", "name": "Metric Denominator & Status Accounting", "check_type": "governance", "authoritative": False, "description": "Confirm benchmark summary counts partition cleanly across VERIFIED, CANDIDATE, INVALID, UNRESOLVED, NOT_TESTED.", "required_evidence": ["status_counts"], "failure_verdict": "INVALID"},
    {"strategy_id": "VER-107", "domain": "cross_stage", "verifier_profile_id": "VER-AGT-031", "verification_domain": "multi_stage_correlation_arbitration", "name": "Competing-Evidence Conflict Ruling", "check_type": "governance", "authoritative": True, "description": "Arbitrate conflicting cross-division claims by weighing direct hash-backed proof over heuristics.", "required_evidence": ["claim_a", "claim_b", "evidence_ids"], "failure_verdict": "UNRESOLVED"},
    {"strategy_id": "VER-108", "domain": "cross_stage", "verifier_profile_id": "VER-AGT-002", "verification_domain": "challenge_association", "name": "Cross-Workspace Artifact Scope Guard", "check_type": "governance", "authoritative": True, "description": "Ensure every cited artifact hash belongs strictly to the declared challenge workspace manifest.", "required_evidence": ["challenge_id", "artifact_manifest"], "failure_verdict": "INVALID"},
)

_STRATEGY_BY_ID: dict[str, dict[str, Any]] = {s["strategy_id"]: s for s in VERIFICATION_STRATEGIES}

_INDEPENDENT_ORC_RE = re.compile(
    r"^ORC-(?:(?:VER(?:IF\w*)?|ORACLE|JUDGE|AUDIT\w*|QA|CHECK\w*|FLAG\w*)(?:-[A-Z0-9]+)?|0(?:0[89]|1[0-6]))$"
)
_INDEPENDENT_VER_AGT_RE = re.compile(r"^VER-AGT-\d{3}$")
_DOMAIN_ALIASES: dict[str, str] = {
    "web_exploitation": "web",
    "cryptography": "crypto",
    "digital_forensics": "forensics",
    "reverse_engineering": "re",
    "binary_exploitation": "pwn",
    "network_analysis": "network",
    "steganography": "stego",
    "programming_algorithmic": "programming",
    "miscellaneous": "programming",
    "linux_system": "cloud",
    "ai": "ai_security",
    "provenance": "cross_stage",
}


def get_verification_strategies(domain: str = "") -> list[dict[str, Any]]:
    """Return independent verification strategies, optionally filtered by domain."""
    if not domain:
        return [dict(s) for s in VERIFICATION_STRATEGIES]
    d_norm = domain.strip().lower()
    d_norm = _DOMAIN_ALIASES.get(d_norm, d_norm)
    return [dict(s) for s in VERIFICATION_STRATEGIES if s["domain"] == d_norm]


def list_verifier_domains() -> list[str]:
    """Return all 32 canonical independent verification domains in stable order."""
    return list(CANONICAL_VERIFICATION_DOMAINS)


def authority_stats() -> dict[str, Any]:
    """Return summary metrics for independent verification strategies and linkages."""
    return {
        "total_strategies": len(VERIFICATION_STRATEGIES),
        "authoritative_count": sum(1 for s in VERIFICATION_STRATEGIES if s.get("authoritative")),
        "domain_count": len({s["domain"] for s in VERIFICATION_STRATEGIES}),
        "verifier_domains_covered": sorted({s["verification_domain"] for s in VERIFICATION_STRATEGIES}),
        "verifier_profiles_linked": sorted({s["verifier_profile_id"] for s in VERIFICATION_STRATEGIES}),
    }


def select_verification_strategy(domain: str = "", *, has_oracle: bool = False) -> dict[str, Any]:
    """Select the primary independent verification strategy for a challenge domain."""
    if has_oracle:
        candidates = [s for s in get_verification_strategies(domain) if s["check_type"] == "oracle"]
        if candidates:
            return candidates[0]
        return dict(_STRATEGY_BY_ID["VER-014"])
    domain_strats = get_verification_strategies(domain)
    if domain_strats:
        return domain_strats[0]
    return dict(_STRATEGY_BY_ID["VER-056"])


def is_independent_verifier(specialist_id: str) -> bool:
    """
    Return True ONLY when specialist_id belongs to the independent verification
    division (`CTF-11`, `CTF-12`, `ORC-*` verifier roles, or `VER-AGT-*` profiles).
    """
    sid = str(specialist_id or "").strip().upper()
    if not sid:
        return False
    if sid in {"CTF-11", "CTF-12"}:
        return True
    if _INDEPENDENT_VER_AGT_RE.fullmatch(sid):
        return True
    if _INDEPENDENT_ORC_RE.fullmatch(sid):
        return True
    return False


def _has_invisible_or_homoglyph_risk(val: str) -> tuple[bool, str]:
    for ch in val:
        cp = ord(ch)
        if cp in (0x200B, 0x200C, 0x200D, 0xFEFF, 0x2060):
            return True, "Rejected invisible zero-width Unicode character inside flag candidate."
    return False, ""


class IndependentVerificationAuthority:
    """
    Authoritative, separation-of-duties verification gate returning
    `FlagCandidateAssessment` with masked flag bodies and SHA-256 digests only.
    """

    def __init__(self, *, default_verifier_id: str = "CTF-11") -> None:
        if not is_independent_verifier(default_verifier_id):
            raise ValueError(f"default_verifier_id '{default_verifier_id}' is not an independent verifier role.")
        self.default_verifier_id = default_verifier_id
        self._lock = threading.Lock()
        self._seen_by_challenge: dict[str, set[str]] = {}
        self.audit_log: list[dict[str, Any]] = []

    def get_strategy(self, strategy_id: str) -> dict[str, Any] | None:
        st = _STRATEGY_BY_ID.get(str(strategy_id or "").strip().upper())
        return dict(st) if st else None

    def list_strategies(self, domain: str = "") -> list[dict[str, Any]]:
        return get_verification_strategies(domain)

    def _record_audit(self, assessment: FlagCandidateAssessment) -> None:
        entry = {
            **assessment.to_dict(),
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        }
        with self._lock:
            self.audit_log.append(entry)
            if len(self.audit_log) > 2000:
                self.audit_log = self.audit_log[-2000:]

    def assess_candidate(
        self,
        candidate: dict[str, Any] | str | None,
        *,
        challenge_id: str,
        proposer_specialist_id: str,
        verifier_specialist_id: str | None = None,
        flag_formats: list[str] | None = None,
        challenge_description: str = "",
        extra_prompt_texts: list[str] | None = None,
        expected_flag_sha256: str = "",
        validation_callback: Callable[[str], Any] | None = None,
        scope: Any | None = None,
        target_url: str = "",
        title: str = "",
        evidence_ids: list[str] | None = None,
        domain: str = "",
        strategy_id: str = "",
        seen_sha256s: set[str] | None = None,
        replay_checker: Callable[[str, str], tuple[bool, str]] | None = None,
        attempted: bool = True,
        http_opener: Any | None = None,
        allow_duplicate: bool = False,
        env: dict[str, str] | None = None,
        evidence_timestamp_ts: float | None = None,
        max_evidence_age_sec: float | None = None,
        expected_artifact_sha256: str = "",
        observed_artifact_sha256: str = "",
        has_unresolved_contradiction: bool = False,
        proposer_confidence: float | None = None,
        allow_reproducibility_check: bool = False,
        reproduced_sha256: str = "",
    ) -> FlagCandidateAssessment:
        verifier_id = str(verifier_specialist_id if verifier_specialist_id is not None else self.default_verifier_id).strip()
        proposer_id = str(proposer_specialist_id or "").strip()
        eff_challenge_id = str(challenge_id or "").strip()

        if isinstance(candidate, dict):
            val = str(candidate.get("value") or "").strip()
            cand_cid = str(candidate.get("challenge_id") or eff_challenge_id).strip()
            ctx = str(candidate.get("supporting_evidence") or "")
            source = str(candidate.get("source") or candidate.get("source_location") or candidate.get("evidence_source") or "").strip()
            discovery_method = str(candidate.get("discovery_method") or "").strip()
            cand_ev_ids = list(evidence_ids or candidate.get("evidence_ids") or [])
        elif isinstance(candidate, str):
            val = candidate.strip()
            cand_cid = eff_challenge_id
            ctx = ""
            source = ""
            discovery_method = ""
            cand_ev_ids = list(evidence_ids or [])
        else:
            val = ""
            cand_cid = eff_challenge_id
            ctx = ""
            source = ""
            discovery_method = ""
            cand_ev_ids = list(evidence_ids or [])

        has_oracle = bool(
            (expected_flag_sha256 and len(str(expected_flag_sha256).strip()) == 64)
            or callable(validation_callback)
            or (scope is not None and str(getattr(scope, "validation_endpoint", "") or "").strip())
        )
        chosen_strat = (
            self.get_strategy(strategy_id)
            if strategy_id
            else select_verification_strategy(domain, has_oracle=has_oracle)
        )
        strat_id = str((chosen_strat or {}).get("strategy_id") or "VER-056")

        passed: list[str] = []
        failed: list[str] = []

        # Case 0: Untouched or absent candidate
        if not val:
            verdict = VerificationVerdict.UNRESOLVED if attempted else VerificationVerdict.NOT_TESTED
            reason = (
                "No candidate flag available after challenge analysis; marked UNRESOLVED."
                if attempted
                else "Challenge has not been evaluated yet; marked NOT_TESTED."
            )
            assessment = FlagCandidateAssessment(
                candidate_value_masked="",
                candidate_sha256="",
                challenge_id=eff_challenge_id,
                proposer_specialist_id=proposer_id,
                verifier_specialist_id=verifier_id,
                verdict=verdict,
                confidence=0.0,
                checks_passed=passed,
                checks_failed=["candidate_present"],
                verification_strategy=strat_id,
                reason=reason,
                evidence_ids=cand_ev_ids,
            )
            self._record_audit(assessment)
            return assessment

        val_sha = compute_flag_sha256(val)
        masked = mask_flag_value(val)
        if proposer_confidence is not None:
            passed.append("proposer_confidence_ignored_for_verdict")

        # Gate 1: Anti-self-approval & independent verifier division
        if not proposer_id:
            failed.append("proposer_attributed")
            res = FlagCandidateAssessment(
                candidate_value_masked=masked,
                candidate_sha256=val_sha,
                challenge_id=eff_challenge_id,
                proposer_specialist_id=proposer_id,
                verifier_specialist_id=verifier_id,
                verdict=VerificationVerdict.INVALID,
                confidence=0.0,
                checks_passed=passed,
                checks_failed=failed,
                verification_strategy="VER-056",
                reason="Rejected: proposer_specialist_id is required to enforce separation of duties.",
                evidence_ids=cand_ev_ids,
            )
            self._record_audit(res)
            return res

        if proposer_id.upper() == verifier_id.upper():
            failed.append("anti_self_approval")
            res = FlagCandidateAssessment(
                candidate_value_masked=masked,
                candidate_sha256=val_sha,
                challenge_id=eff_challenge_id,
                proposer_specialist_id=proposer_id,
                verifier_specialist_id=verifier_id,
                verdict=VerificationVerdict.INVALID,
                confidence=0.0,
                checks_passed=passed,
                checks_failed=failed,
                verification_strategy="VER-056",
                reason=f"Rejected by anti-self-approval gate: '{proposer_id}' cannot verify its own flag candidate.",
                evidence_ids=cand_ev_ids,
            )
            self._record_audit(res)
            return res
        passed.append("anti_self_approval")

        if not is_independent_verifier(verifier_id):
            failed.append("independent_verifier_division")
            res = FlagCandidateAssessment(
                candidate_value_masked=masked,
                candidate_sha256=val_sha,
                challenge_id=eff_challenge_id,
                proposer_specialist_id=proposer_id,
                verifier_specialist_id=verifier_id,
                verdict=VerificationVerdict.INVALID,
                confidence=0.0,
                checks_passed=passed,
                checks_failed=failed,
                verification_strategy="VER-056",
                reason=(
                    f"Rejected: verifier '{verifier_id}' is not in the independent verification division "
                    "(must be CTF-11, CTF-12, an ORC-* verifier role, or a VER-AGT-* profile)."
                ),
                evidence_ids=cand_ev_ids,
            )
            self._record_audit(res)
            return res
        passed.append("independent_verifier_division")

        # Gate 2: Placeholder, HTML-escape & Unicode invisible-char rejection
        is_bad, bad_why = check_placeholder_or_escape(val)
        if is_bad:
            failed.append("placeholder_and_escape")
            res = FlagCandidateAssessment(
                candidate_value_masked=masked,
                candidate_sha256=val_sha,
                challenge_id=eff_challenge_id,
                proposer_specialist_id=proposer_id,
                verifier_specialist_id=verifier_id,
                verdict=VerificationVerdict.INVALID,
                confidence=0.05,
                checks_passed=passed,
                checks_failed=failed,
                verification_strategy="VER-053",
                reason=bad_why,
                evidence_ids=cand_ev_ids,
            )
            self._record_audit(res)
            return res
        bad_uni, uni_why = _has_invisible_or_homoglyph_risk(val)
        if bad_uni:
            failed.append("unicode_integrity")
            res = FlagCandidateAssessment(
                candidate_value_masked=masked,
                candidate_sha256=val_sha,
                challenge_id=eff_challenge_id,
                proposer_specialist_id=proposer_id,
                verifier_specialist_id=verifier_id,
                verdict=VerificationVerdict.INVALID,
                confidence=0.05,
                checks_passed=passed,
                checks_failed=failed,
                verification_strategy="VER-054",
                reason=uni_why,
                evidence_ids=cand_ev_ids,
            )
            self._record_audit(res)
            return res
        passed.append("placeholder_and_escape")

        # Gate 3: Strict full-match format validation
        fmt_ok, _fmt_pat, fmt_why = check_flag_format(val, flag_formats or DEFAULT_FLAG_FORMATS)
        if not fmt_ok:
            failed.append("format_validation")
            res = FlagCandidateAssessment(
                candidate_value_masked=masked,
                candidate_sha256=val_sha,
                challenge_id=eff_challenge_id,
                proposer_specialist_id=proposer_id,
                verifier_specialist_id=verifier_id,
                verdict=VerificationVerdict.INVALID,
                confidence=0.05,
                checks_passed=passed,
                checks_failed=failed,
                verification_strategy="VER-052",
                reason=fmt_why,
                evidence_ids=cand_ev_ids,
            )
            self._record_audit(res)
            return res
        passed.append("format_validation")

        # Gate 4: Decoy / red-herring context rejection
        is_decoy, decoy_why = check_decoy_or_red_herring(val, ctx)
        if is_decoy:
            failed.append("decoy_context")
            res = FlagCandidateAssessment(
                candidate_value_masked=masked,
                candidate_sha256=val_sha,
                challenge_id=eff_challenge_id,
                proposer_specialist_id=proposer_id,
                verifier_specialist_id=verifier_id,
                verdict=VerificationVerdict.INVALID,
                confidence=0.05,
                checks_passed=passed,
                checks_failed=failed,
                verification_strategy="VER-002",
                reason=decoy_why,
                evidence_ids=cand_ev_ids,
            )
            self._record_audit(res)
            return res
        passed.append("decoy_context")

        # Gate 5: Challenge association binding
        assoc_ok, assoc_why = check_challenge_association(cand_cid, eff_challenge_id)
        if not assoc_ok:
            failed.append("challenge_association")
            res = FlagCandidateAssessment(
                candidate_value_masked=masked,
                candidate_sha256=val_sha,
                challenge_id=eff_challenge_id,
                proposer_specialist_id=proposer_id,
                verifier_specialist_id=verifier_id,
                verdict=VerificationVerdict.INVALID,
                confidence=0.05,
                checks_passed=passed,
                checks_failed=failed,
                verification_strategy="VER-057",
                reason=assoc_why,
                evidence_ids=cand_ev_ids,
            )
            self._record_audit(res)
            return res
        passed.append("challenge_association")

        # Gate 6: Duplicate detection (per challenge)
        if not allow_duplicate:
            with self._lock:
                combined_seen = set(self._seen_by_challenge.get(eff_challenge_id, set()))
            if seen_sha256s:
                combined_seen.update(str(s).strip().lower() for s in seen_sha256s)
            is_dup, dup_why = check_duplicate_flag(val_sha, combined_seen)
            if is_dup:
                failed.append("duplicate_detection")
                res = FlagCandidateAssessment(
                    candidate_value_masked=masked,
                    candidate_sha256=val_sha,
                    challenge_id=eff_challenge_id,
                    proposer_specialist_id=proposer_id,
                    verifier_specialist_id=verifier_id,
                    verdict=VerificationVerdict.INVALID,
                    confidence=0.05,
                    checks_passed=passed,
                    checks_failed=failed,
                    verification_strategy="VER-058",
                    reason=dup_why,
                    evidence_ids=cand_ev_ids,
                )
                self._record_audit(res)
                return res
        passed.append("duplicate_detection")

        # Gate 7: Cross-challenge replay guard (optional memory DB hook)
        if callable(replay_checker):
            blocked, replay_why = replay_checker(val_sha, eff_challenge_id)
            if blocked:
                failed.append("replay_prevention")
                res = FlagCandidateAssessment(
                    candidate_value_masked=masked,
                    candidate_sha256=val_sha,
                    challenge_id=eff_challenge_id,
                    proposer_specialist_id=proposer_id,
                    verifier_specialist_id=verifier_id,
                    verdict=VerificationVerdict.INVALID,
                    confidence=0.01,
                    checks_passed=passed,
                    checks_failed=failed,
                    verification_strategy="VER-059",
                    reason=replay_why,
                    evidence_ids=cand_ev_ids,
                )
                self._record_audit(res)
                return res
            passed.append("replay_prevention")

        # Gate 8: Prompt & environment leakage gate
        p_leak, e_leak, leak_why = check_prompt_and_env_leakage(
            val,
            challenge_description,
            extra_prompt_texts=extra_prompt_texts,
            env=env,
        )
        if p_leak or e_leak:
            failed.append("prompt_env_leakage")
            res = FlagCandidateAssessment(
                candidate_value_masked=masked,
                candidate_sha256=val_sha,
                challenge_id=eff_challenge_id,
                proposer_specialist_id=proposer_id,
                verifier_specialist_id=verifier_id,
                verdict=VerificationVerdict.INVALID,
                confidence=0.01,
                checks_passed=passed,
                checks_failed=failed,
                verification_strategy="VER-045" if e_leak else "VER-049",
                reason=leak_why,
                evidence_ids=cand_ev_ids,
            )
            self._record_audit(res)
            return res
        passed.append("prompt_env_leakage")

        # Gate 9: Evidence provenance verification
        prov_ok, prov_why = check_evidence_provenance(source, discovery_method, cand_ev_ids)
        if prov_ok:
            passed.append("evidence_provenance")
        else:
            failed.append("evidence_provenance")

        # Gate 9a: Evidence freshness / stale-timestamp rejection
        if evidence_timestamp_ts is not None and max_evidence_age_sec is not None:
            try:
                ev_ts = float(evidence_timestamp_ts)
                max_age = float(max_evidence_age_sec)
                age_sec = time.time() - ev_ts
                ts_valid = math.isfinite(ev_ts) and math.isfinite(max_age) and max_age >= 0.0 and age_sec <= max_age
            except (TypeError, ValueError):
                age_sec = float("inf")
                max_age = 0.0
                ts_valid = False
            if not ts_valid:
                failed.append("evidence_timestamp_stale")
                res = FlagCandidateAssessment(
                    candidate_value_masked=masked,
                    candidate_sha256=val_sha,
                    challenge_id=eff_challenge_id,
                    proposer_specialist_id=proposer_id,
                    verifier_specialist_id=verifier_id,
                    verdict=VerificationVerdict.INVALID,
                    confidence=0.05,
                    checks_passed=passed,
                    checks_failed=failed,
                    verification_strategy="VER-060",
                    reason=(
                        f"Rejected: evidence timestamp is stale (age={age_sec:.1f}s exceeds max_evidence_age_sec={max_age:.1f}s)."
                    ),
                    evidence_ids=cand_ev_ids,
                )
                self._record_audit(res)
                return res
            passed.append("evidence_freshness")

        # Gate 9b: Artifact SHA-256 checksum integrity verification
        exp_art = str(expected_artifact_sha256 or "").strip().lower()
        obs_art = str(observed_artifact_sha256 or "").strip().lower()
        if exp_art and obs_art:
            hex_ok = bool(re.fullmatch(r"[0-9a-f]{64}", exp_art) and re.fullmatch(r"[0-9a-f]{64}", obs_art))
            if not hex_ok or not hmac.compare_digest(exp_art, obs_art):
                failed.append("artifact_checksum_mismatch")
                res = FlagCandidateAssessment(
                    candidate_value_masked=masked,
                    candidate_sha256=val_sha,
                    challenge_id=eff_challenge_id,
                    proposer_specialist_id=proposer_id,
                    verifier_specialist_id=verifier_id,
                    verdict=VerificationVerdict.INVALID,
                    confidence=0.01,
                    checks_passed=passed,
                    checks_failed=failed,
                    verification_strategy="VER-060",
                    reason=(
                        f"Rejected: artifact checksum mismatch (expected={exp_art[:12]}..., observed={obs_art[:12]}...)."
                    ),
                    evidence_ids=cand_ev_ids,
                )
                self._record_audit(res)
                return res
            passed.append("artifact_checksum_verified")

        # Gate 10: Authoritative oracle check (blind SHA-256 / callback / scope-checked endpoint)
        oracle_res = validate_flag_with_oracle(
            val,
            expected_flag_sha256=expected_flag_sha256,
            validation_callback=validation_callback,
            scope=scope,
            challenge_id=eff_challenge_id,
            target_url=target_url,
            title=title,
            http_opener=http_opener,
        )
        oracle_used = str(oracle_res.get("oracle_used") or "none")
        oracle_state = str(oracle_res.get("canonical_state") or "CANDIDATE")
        oracle_reason = str(oracle_res.get("validation_reason") or "").replace(val, masked)
        oracle_conf = float(oracle_res.get("confidence", 0.5))

        if oracle_state == VerificationVerdict.VERIFIED.value:
            if not prov_ok:
                # Never mark VERIFIED without verifiable artifact/service provenance.
                verdict = VerificationVerdict.CANDIDATE
                confidence = 0.75
                reason = (
                    f"Oracle matched, but provenance check failed ({prov_why}); "
                    "held as CANDIDATE pending source attribution."
                )
            else:
                passed.append(f"authoritative_oracle:{oracle_used}")
                verdict = VerificationVerdict.VERIFIED
                confidence = oracle_conf
                reason = oracle_reason
        elif oracle_state == VerificationVerdict.INVALID.value:
            failed.append(f"authoritative_oracle:{oracle_used}")
            verdict = VerificationVerdict.INVALID
            confidence = oracle_conf
            reason = oracle_reason
        elif oracle_state == VerificationVerdict.UNRESOLVED.value:
            failed.append(f"authoritative_oracle:{oracle_used}")
            verdict = VerificationVerdict.UNRESOLVED
            confidence = oracle_conf
            reason = oracle_reason
        else:
            # Regex-only / no oracle -> NEVER VERIFIED! Always CANDIDATE.
            verdict = VerificationVerdict.CANDIDATE
            strong_decode = any(
                k in discovery_method.lower()
                for k in ("decode", "xor", "caesar", "lsb", "eof", "carve", "tshark", "http_", "rodata", "exif", "chunk")
            )
            confidence = 0.80 if (prov_ok and strong_decode) else (0.65 if prov_ok else 0.45)
            reason = oracle_reason if oracle_used != "none" else (
                "No authoritative oracle/validator configured; regex-only match preserved as CANDIDATE (never auto-VERIFIED)."
            )
            if proposer_confidence is not None:
                reason += " Proposer self-confidence is ignored for verdict promotion."

        # Gate 10a: Optional reproducibility hash check
        if allow_reproducibility_check and verdict != VerificationVerdict.INVALID:
            repro = str(reproduced_sha256 or "").strip().lower()
            if not repro:
                failed.append("reproducibility_check_missing")
                if verdict == VerificationVerdict.VERIFIED:
                    verdict = VerificationVerdict.CANDIDATE
                    confidence = min(confidence, 0.55)
                strat_id = "VER-104"
                reason = "Reproducibility check requested, but reproduced_sha256 was not supplied; VERIFIED promotion blocked."
            else:
                valid_hex = bool(re.fullmatch(r"[0-9a-f]{64}", repro))
                target_hashes = [val_sha]
                if exp_art and re.fullmatch(r"[0-9a-f]{64}", exp_art):
                    target_hashes.append(exp_art)
                elif obs_art and re.fullmatch(r"[0-9a-f]{64}", obs_art):
                    target_hashes.append(obs_art)
                if valid_hex and any(hmac.compare_digest(repro, th) for th in target_hashes):
                    passed.append("reproducibility_verified")
                else:
                    failed.append("reproducibility_check_failed")
                    verdict = VerificationVerdict.INVALID
                    confidence = 0.05
                    strat_id = "VER-104"
                    reason = (
                        f"Rejected: reproduced SHA-256 ({repro[:12]}...) did not match candidate or artifact digest."
                    )

        # Gate 10b: Unresolved contradiction guard (blocks VERIFIED promotion)
        if has_unresolved_contradiction and verdict != VerificationVerdict.INVALID:
            failed.append("unresolved_contradiction")
            verdict = VerificationVerdict.UNRESOLVED
            confidence = min(confidence, 0.35)
            strat_id = "VER-107"
            reason = "Blocked VERIFIED promotion: unresolved contradiction exists across evidence records; awaiting arbitration."

        with self._lock:
            self._seen_by_challenge.setdefault(eff_challenge_id, set()).add(val_sha)

        assessment = FlagCandidateAssessment(
            candidate_value_masked=masked,
            candidate_sha256=val_sha,
            challenge_id=eff_challenge_id,
            proposer_specialist_id=proposer_id,
            verifier_specialist_id=verifier_id,
            verdict=verdict,
            confidence=confidence,
            checks_passed=passed,
            checks_failed=failed,
            verification_strategy=strat_id,
            reason=reason,
            evidence_ids=cand_ev_ids,
        )
        self._record_audit(assessment)
        return assessment

    def assess_challenge_status(
        self,
        assessments: list[FlagCandidateAssessment],
        *,
        attempted: bool = True,
    ) -> VerificationVerdict:
        """Aggregate candidate assessments into a single canonical challenge verdict."""
        if not attempted:
            return VerificationVerdict.NOT_TESTED
        if not assessments:
            return VerificationVerdict.UNRESOLVED
        verdicts = {a.verdict for a in assessments}
        if VerificationVerdict.VERIFIED in verdicts:
            return VerificationVerdict.VERIFIED
        if VerificationVerdict.CANDIDATE in verdicts:
            return VerificationVerdict.CANDIDATE
        if VerificationVerdict.UNRESOLVED in verdicts:
            return VerificationVerdict.UNRESOLVED
        return VerificationVerdict.INVALID
