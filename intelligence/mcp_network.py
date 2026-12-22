#!/usr/bin/env python3
"""
STRIX CTF Intelligence Architecture — Consolidated 56-Capability Unified MCP Network
(`intelligence/mcp_network.py`).

Consolidates ALL 33 Section-7 capability domains inside one zero-daemon,
pure-Python, read-only/static-safe module providing 41 new `ctf_*` MCP tool
schemas and handlers that combine with the 15 original tools in `mcp_ctf_server.py`
to expose exactly **56** unique MCP capabilities.

Safety guarantees:
  - ZERO `eval()` / `exec()`, ZERO shell calls on untrusted inputs.
  - ZERO file writes, archive extraction, `.pyc` imports, or repo cloning.
  - Refuses any path referencing forbidden enterprise paths (`/.strix`, `strix-portable`).
  - Redacts detected secret/credential substrings before returning output.
  - Frames every tool strictly around educational CTF analysis, RFC/protocol specs,
    mathematical verification, static artifact inspection, and defensive security.
"""
from __future__ import annotations

import ast
import base64
import collections
import hashlib
import io
import json
import math
import operator
import re
import sqlite3
import struct
import tarfile
import urllib.parse
import wave
import zipfile
import zlib
from pathlib import Path
from typing import Any

from strix_paths import _is_forbidden_enterprise_path

# All 33 canonical Section-7 MCP domains
MCP_DOMAINS: tuple[str, ...] = (
    "mathematical_reasoning",
    "symbolic_computation",
    "constraint_solving",
    "cryptographic_artifact_analysis",
    "file_identification",
    "archive_inspection",
    "binary_metadata",
    "disassembly_interpretation",
    "debugger_evidence_interpretation",
    "source_code_analysis",
    "document_analysis",
    "image_analysis",
    "audio_analysis",
    "metadata_extraction",
    "memory_artifact_analysis",
    "filesystem_analysis",
    "pcap_interpretation",
    "protocol_references",
    "http_evidence_inspection",
    "graphql_schema_interpretation",
    "api_documentation",
    "sqlite_analysis",
    "git_history_analysis",
    "knowledge_retrieval",
    "educational_research",
    "challenge_classification",
    "specialist_discovery",
    "tool_discovery",
    "evidence_correlation",
    "flag_verification",
    "benchmark_evaluation",
    "workspace_management",
    "report_generation",
)

# Domain mapping for the 15 original mcp_ctf_server.py tools
BASE_TOOL_DOMAINS: dict[str, str] = {
    "ctf_status": "workspace_management",
    "ctf_inspect_artifact_deep": "file_identification",
    "ctf_crypto_math_analyze": "cryptographic_artifact_analysis",
    "ctf_binary_analyze": "binary_metadata",
    "ctf_reverse_engineer_evidence": "disassembly_interpretation",
    "ctf_pcap_analyze": "pcap_interpretation",
    "ctf_protocol_reference": "protocol_references",
    "ctf_query_knowledge": "knowledge_retrieval",
    "ctf_discover_tools": "tool_discovery",
    "ctf_manage_workspace": "workspace_management",
    "ctf_correlate_evidence": "evidence_correlation",
    "ctf_validate_flag": "flag_verification",
    "ctf_independent_verify": "flag_verification",
    "ctf_generate_report": "report_generation",
    "ctf_solve_challenge": "challenge_classification",
}

_SECRET_REDACT_PATTERNS: tuple[re.Pattern[str], ...] = (
    re.compile(r"\bsk-[A-Za-z0-9_\-]{12,}"),
    re.compile(r"\bghp_[A-Za-z0-9]{20,}"),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\bAIza[0-9A-Za-z_\-]{20,}"),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9\-]{10,}"),
    re.compile(r"(Bearer\s+)[A-Za-z0-9._\-]{16,}", re.I),
)


def _redact_text(text: str) -> str:
    out = str(text or "")
    for idx, rx in enumerate(_SECRET_REDACT_PATTERNS):
        if idx == len(_SECRET_REDACT_PATTERNS) - 1:
            out = rx.sub(r"\1[REDACTED]", out)
        else:
            out = rx.sub("[REDACTED]", out)
    return out


def _safe_path(raw_path: str) -> Path | None:
    s = str(raw_path or "").strip()
    if not s or _is_forbidden_enterprise_path(s):
        return None
    p = Path(s)
    if _is_forbidden_enterprise_path(str(p.resolve(strict=False))):
        return None
    return p


def _shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = collections.Counter(data)
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 4)


def _parse_int(val: Any) -> int | None:
    if isinstance(val, bool) or val is None or val == "":
        return None
    if isinstance(val, int):
        return val
    try:
        return int(str(val).strip(), 0)
    except ValueError:
        return None


# ---------------------------------------------------------------------------
# 41 Extended MCP Tool Schemas (15 original + 41 extended = 56 total)
# ---------------------------------------------------------------------------

def _schema(name: str, desc: str, props: dict[str, Any], required: list[str] | None = None) -> dict[str, Any]:
    p = dict(props)
    p.setdefault("specialist_id", {"type": "string"})
    inp: dict[str, Any] = {"type": "object", "properties": p}
    if required:
        inp["required"] = required
    return {"name": name, "description": desc, "inputSchema": inp}


EXTENDED_MCP_TOOLS_SCHEMA: list[dict[str, Any]] = [
    _schema("ctf_math_reasoning", "Exact integer math utilities: gcd, egcd, modinv, crt, is_prime, iroot, small_factors, totient.", {"operation": {"type": "string"}, "a": {"type": "string"}, "b": {"type": "string"}, "m": {"type": "string"}, "n": {"type": "string"}, "k": {"type": "integer"}, "remainders": {"type": "array", "items": {"type": "string"}}, "moduli": {"type": "array", "items": {"type": "string"}}}, ["operation"]),
    _schema("ctf_symbolic_compute", "Safe AST arithmetic evaluator (no eval) with optional SymPy simplify/factor/expand/solve.", {"expression": {"type": "string"}, "operation": {"type": "string", "default": "eval"}, "modulus": {"type": "string"}, "variable": {"type": "string", "default": "x"}}, ["expression"]),
    _schema("ctf_constraint_solve", "Solve linear modular congruences (a*x == b mod m) and bounded bit-constraint checks safely.", {"a": {"type": "string"}, "b": {"type": "string"}, "m": {"type": "string"}, "congruences": {"type": "array", "items": {"type": "object"}}}),
    _schema("ctf_encoding_detect", "Detect Base64/Base32/Base58/Base85/Hex/Binary/Morse/ROT13/URL/JWT encodings with entropy stats.", {"text": {"type": "string"}}, ["text"]),
    _schema("ctf_hash_identify", "Identify candidate cryptographic hash/digest formats from length, prefix, and alphabet.", {"digest": {"type": "string"}}, ["digest"]),
    _schema("ctf_cipher_analyze", "Compute Index of Coincidence, letter frequencies, and Caesar/Atbash/single-byte XOR hints.", {"ciphertext": {"type": "string"}}, ["ciphertext"]),
    _schema("ctf_asn1_cert_inspect", "Parse PEM/DER block types, lengths, SHA-256 fingerprints, and basic ASN.1 TLV structure.", {"pem_text": {"type": "string"}, "artifact_path": {"type": "string"}}),
    _schema("ctf_file_identify", "Identify file format via magic bytes against protocol/format references plus SHA-256 and entropy.", {"artifact_path": {"type": "string"}, "hex_prefix": {"type": "string"}}),
    _schema("ctf_entropy_profile", "Compute windowed Shannon entropy across an artifact to locate packed/encrypted/overlay regions.", {"artifact_path": {"type": "string"}, "window_size": {"type": "integer", "default": 256}, "max_windows": {"type": "integer", "default": 64}}, ["artifact_path"]),
    _schema("ctf_archive_inspect", "List ZIP/TAR/GZIP archive entries read-only with traversal, symlink, and compression-ratio checks.", {"artifact_path": {"type": "string"}}, ["artifact_path"]),
    _schema("ctf_binary_metadata", "Pure-Python static header metadata summary for ELF, PE, Mach-O, WASM, DEX, and .pyc artifacts.", {"artifact_path": {"type": "string"}}, ["artifact_path"]),
    _schema("ctf_disassembly_interpret", "Interpret supplied disassembly text for function boundaries, call targets, loops, and XOR idioms.", {"disasm_text": {"type": "string"}}, ["disasm_text"]),
    _schema("ctf_debugger_evidence_interpret", "Interpret GDB register/backtrace/signal output for stack alignment, canary, and crash context.", {"trace_text": {"type": "string"}}, ["trace_text"]),
    _schema("ctf_source_code_audit", "Defensive static AST/pattern audit for OWASP risk classes and secret literals (redacted).", {"code": {"type": "string"}, "language": {"type": "string", "default": "auto"}}, ["code"]),
    _schema("ctf_deobfuscate_script", "Static read-only inspection of hex/unicode/base64/chr-array script obfuscation (never executes).", {"script_text": {"type": "string"}}, ["script_text"]),
    _schema("ctf_document_analyze", "Pure-Python PDF keyword/object/overlay inspection and OOXML macro/metadata triage.", {"artifact_path": {"type": "string"}}, ["artifact_path"]),
    _schema("ctf_image_analyze", "Pure-Python PNG chunk/CRC/IEND overlay, JPEG marker/SOF, and BMP dimension integrity check.", {"artifact_path": {"type": "string"}}, ["artifact_path"]),
    _schema("ctf_audio_analyze", "Pure-Python WAV RIFF header, bit-depth, duration, silence ratio, and LSB distribution analyzer.", {"artifact_path": {"type": "string"}}, ["artifact_path"]),
    _schema("ctf_metadata_extract", "Unified static metadata extraction (EXIF markers, XMP XML, PDF Info, PNG tEXt, SHA-256).", {"artifact_path": {"type": "string"}}, ["artifact_path"]),
    _schema("ctf_memory_artifact_analyze", "Parse Volatility3 plugin text outputs or scan bounded dump slices for URLs/paths/markers.", {"text_output": {"type": "string"}, "artifact_path": {"type": "string"}}),
    _schema("ctf_filesystem_analyze", "Parse fls/mmls output, deleted entries, partition byte offsets, and FS superblock magics.", {"fls_output": {"type": "string"}, "mmls_output": {"type": "string"}, "sector_size": {"type": "integer", "default": 512}}),
    _schema("ctf_pcap_filter_guide", "Generate validated Wireshark/tshark display filters (`-Y`) for defensive traffic analysis.", {"intent": {"type": "string"}, "protocol": {"type": "string"}}),
    _schema("ctf_http_evidence_inspect", "Inspect raw HTTP request/response text or HAR JSON for CSP/CORS/HSTS/cookie flags (redacted).", {"raw_http": {"type": "string"}, "har_json": {"type": "object"}}),
    _schema("ctf_graphql_schema_inspect", "Analyze GraphQL introspection JSON or SDL for exposed mutations, sensitive fields, and depth risks.", {"schema_json": {"type": "object"}, "sdl_text": {"type": "string"}}),
    _schema("ctf_api_spec_inspect", "Analyze OpenAPI/Swagger dict for unauthenticated routes, path IDs, deprecated endpoints, and schemes.", {"spec": {"type": "object"}}, ["spec"]),
    _schema("ctf_sqlite_analyze", "Inspect SQLite database strictly read-only (?mode=ro): tables, schemas, counts, WAL/journal notes.", {"db_path": {"type": "string"}, "sample_limit": {"type": "integer", "default": 3}}, ["db_path"]),
    _schema("ctf_git_history_analyze", "Read-only Git diff/log analysis and safe `.git` metadata inspection (no hooks, redacted secrets).", {"log_text": {"type": "string"}, "repo_dir": {"type": "string"}}),
    _schema("ctf_knowledge_stats", "Return exact read-only counts across both FTS5 KB DBs, catalogs, repos, tools, and graph.", {}),
    _schema("ctf_educational_research", "Return spoiler-free conceptual guide, prerequisites, progressive hints, and public learning refs.", {"topic": {"type": "string"}, "category": {"type": "string"}, "level": {"type": "integer", "default": 1}}, ["topic"]),
    _schema("ctf_classify_challenge", "Classify a CTF challenge title/description/artifacts into primary/secondary categories and playbook.", {"title": {"type": "string"}, "description": {"type": "string", "default": ""}, "target_url": {"type": "string", "default": ""}, "artifacts": {"type": "array", "items": {"type": "object"}}}, ["title"]),
    _schema("ctf_lookup_skill", "Search/retrieve educational CTF skills (630) and methodologies (225) by keyword, ID, or category.", {"query": {"type": "string"}, "skill_id": {"type": "string"}, "category": {"type": "string"}, "limit": {"type": "integer", "default": 6}}),
    _schema("ctf_discover_specialists", "Discover ranked specialist profiles across the 240-specialist registry by division or query.", {"query": {"type": "string"}, "division": {"type": "string"}, "verifiers_only": {"type": "boolean", "default": False}, "limit": {"type": "integer", "default": 8}}),
    _schema("ctf_lookup_repos", "Search, list, or summarize the 1,050 deduplicated open-source GitHub repository intelligence catalog.", {"query": {"type": "string"}, "domain": {"type": "string"}, "repo_id": {"type": "string"}, "stats_only": {"type": "boolean", "default": False}, "limit": {"type": "integer", "default": 10}}),
    _schema("ctf_parse_tool_output", "Parse raw stdout/stderr from 13 baseline + extended tools into structured observations.", {"tool_name": {"type": "string"}, "stdout": {"type": "string"}, "stderr": {"type": "string", "default": ""}}, ["tool_name", "stdout"]),
    _schema("ctf_graph_query", "Query the Unified Intelligence Graph (search, traverse, stats, dedup).", {"action": {"type": "string", "default": "search"}, "query": {"type": "string"}, "node_id": {"type": "string"}, "node_type": {"type": "string"}, "category": {"type": "string"}, "max_depth": {"type": "integer", "default": 3}, "limit": {"type": "integer", "default": 12}}),
    _schema("ctf_graph_context", "Build a strictly token-bounded Unified Intelligence Graph prompt context for a challenge.", {"challenge_id": {"type": "string"}, "title": {"type": "string"}, "description": {"type": "string", "default": ""}, "category": {"type": "string", "default": ""}, "max_tokens": {"type": "integer", "default": 1000}}, ["challenge_id", "title"]),
    _schema("ctf_ttp_lookup", "Lookup defensive MITRE ATT&CK / ATLAS / OWASP taxonomy mappings for a category or keyword.", {"query": {"type": "string"}, "category": {"type": "string"}, "limit": {"type": "integer", "default": 8}}),
    _schema("ctf_contradiction_check", "Detect conflicting claims, hashes, algorithms, or status statements across evidence records.", {"evidence": {"type": "array", "items": {"type": "object"}}}, ["evidence"]),
    _schema("ctf_evidence_timeline", "Normalize and chronologically order multi-source forensic/network/log events.", {"events": {"type": "array", "items": {"type": "object"}}}, ["events"]),
    _schema("ctf_verify_candidate_provenance", "Check provenance completeness, decoy indicators, and evidence diversity (masks candidate value).", {"candidate_value": {"type": "string"}, "evidence_ids": {"type": "array", "items": {"type": "string"}}, "source": {"type": "string", "default": ""}, "discovery_method": {"type": "string", "default": ""}}, ["candidate_value"]),
    _schema("ctf_benchmark_evaluate", "Compute deterministic precision/recall/F1/pass-rate metrics or summarize benchmark assurance.", {"predictions": {"type": "array", "items": {"type": "object"}}, "mode": {"type": "string", "default": "metrics"}}),
]

EXTENDED_TOOL_DOMAINS: dict[str, str] = {
    "ctf_math_reasoning": "mathematical_reasoning",
    "ctf_symbolic_compute": "symbolic_computation",
    "ctf_constraint_solve": "constraint_solving",
    "ctf_encoding_detect": "cryptographic_artifact_analysis",
    "ctf_hash_identify": "cryptographic_artifact_analysis",
    "ctf_cipher_analyze": "cryptographic_artifact_analysis",
    "ctf_asn1_cert_inspect": "cryptographic_artifact_analysis",
    "ctf_file_identify": "file_identification",
    "ctf_entropy_profile": "file_identification",
    "ctf_archive_inspect": "archive_inspection",
    "ctf_binary_metadata": "binary_metadata",
    "ctf_disassembly_interpret": "disassembly_interpretation",
    "ctf_debugger_evidence_interpret": "debugger_evidence_interpretation",
    "ctf_source_code_audit": "source_code_analysis",
    "ctf_deobfuscate_script": "source_code_analysis",
    "ctf_document_analyze": "document_analysis",
    "ctf_image_analyze": "image_analysis",
    "ctf_audio_analyze": "audio_analysis",
    "ctf_metadata_extract": "metadata_extraction",
    "ctf_memory_artifact_analyze": "memory_artifact_analysis",
    "ctf_filesystem_analyze": "filesystem_analysis",
    "ctf_pcap_filter_guide": "pcap_interpretation",
    "ctf_http_evidence_inspect": "http_evidence_inspection",
    "ctf_graphql_schema_inspect": "graphql_schema_interpretation",
    "ctf_api_spec_inspect": "api_documentation",
    "ctf_sqlite_analyze": "sqlite_analysis",
    "ctf_git_history_analyze": "git_history_analysis",
    "ctf_knowledge_stats": "knowledge_retrieval",
    "ctf_educational_research": "educational_research",
    "ctf_classify_challenge": "challenge_classification",
    "ctf_lookup_skill": "educational_research",
    "ctf_discover_specialists": "specialist_discovery",
    "ctf_lookup_repos": "tool_discovery",
    "ctf_parse_tool_output": "tool_discovery",
    "ctf_graph_query": "knowledge_retrieval",
    "ctf_graph_context": "challenge_classification",
    "ctf_ttp_lookup": "challenge_classification",
    "ctf_contradiction_check": "evidence_correlation",
    "ctf_evidence_timeline": "evidence_correlation",
    "ctf_verify_candidate_provenance": "flag_verification",
    "ctf_benchmark_evaluate": "benchmark_evaluation",
}

ALL_TOOL_DOMAINS: dict[str, str] = {**BASE_TOOL_DOMAINS, **EXTENDED_TOOL_DOMAINS}
EXTENDED_TOOL_NAMES: tuple[str, ...] = tuple(t["name"] for t in EXTENDED_MCP_TOOLS_SCHEMA)


# ---------------------------------------------------------------------------
# Pure-Python safe math, AST, crypto, format, and static-analysis helpers
# ---------------------------------------------------------------------------

def _egcd(a: int, b: int) -> tuple[int, int, int]:
    x0, x1, y0, y1 = 1, 0, 0, 1
    while b:
        q, a, b = a // b, b, a % b
        x0, x1 = x1, x0 - q * x1
        y0, y1 = y1, y0 - q * y1
    return a, x0, y0


def _is_probable_prime(n: int) -> bool:
    if n < 2:
        return False
    small = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
    for p in small:
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    s = 0
    while d % 2 == 0:
        d //= 2
        s += 1
    for a in (2, 325, 9375, 28178, 450775, 9780504, 1795265022):
        if a % n == 0:
            continue
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _iroot(n: int, k: int) -> tuple[int, bool]:
    if n < 0 and k % 2 == 0:
        raise ValueError("even root of negative integer")
    if k <= 0:
        raise ValueError("root degree must be positive")
    sign = -1 if n < 0 else 1
    n_abs = abs(n)
    if n_abs < 2:
        return sign * n_abs, True
    hi = 1 << ((n_abs.bit_length() + k - 1) // k)
    lo = 0
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if mid ** k <= n_abs:
            lo = mid
        else:
            hi = mid - 1
    return sign * lo, (lo ** k == n_abs)


_SAFE_BINOPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod,
    ast.Pow: lambda a, b: pow(a, b) if abs(b) <= 4096 else (_ for _ in ()).throw(ValueError("exponent too large")),
    ast.BitXor: operator.xor,
    ast.BitAnd: operator.and_,
    ast.BitOr: operator.or_,
    ast.LShift: lambda a, b: a << b if 0 <= b <= 4096 else (_ for _ in ()).throw(ValueError("shift too large")),
    ast.RShift: lambda a, b: a >> b if 0 <= b <= 4096 else (_ for _ in ()).throw(ValueError("shift too large")),
}


def _safe_eval_ast(node: ast.AST, mod: int | None = None) -> int:
    if isinstance(node, ast.Expression):
        return _safe_eval_ast(node.body, mod)
    if isinstance(node, ast.Constant) and isinstance(node.value, int) and not isinstance(node.value, bool):
        return node.value % mod if mod else node.value
    if isinstance(node, ast.UnaryOp):
        v = _safe_eval_ast(node.operand, mod)
        if isinstance(node.op, ast.USub):
            return (-v) % mod if mod else -v
        if isinstance(node.op, ast.UAdd):
            return v
        if isinstance(node.op, ast.Invert):
            return ~v
    if isinstance(node, ast.BinOp) and type(node.op) in _SAFE_BINOPS:
        lv = _safe_eval_ast(node.left, mod if not isinstance(node.op, ast.Pow) else None)
        rv = _safe_eval_ast(node.right, None)
        if isinstance(node.op, ast.Pow) and mod:
            return pow(lv, rv, mod)
        res = _SAFE_BINOPS[type(node.op)](lv, rv)
        return res % mod if mod else res
    raise ValueError(f"unsupported_ast_node:{type(node).__name__}")


def _handle_math_reasoning(args: dict[str, Any]) -> dict[str, Any]:
    op = str(args.get("operation") or "").strip().lower()
    a = _parse_int(args.get("a"))
    b = _parse_int(args.get("b"))
    m = _parse_int(args.get("m"))
    n = _parse_int(args.get("n"))
    if op == "gcd" and a is not None and b is not None:
        return {"ok": True, "operation": op, "result": str(math.gcd(a, b))}
    if op == "egcd" and a is not None and b is not None:
        g, x, y = _egcd(a, b)
        return {"ok": True, "operation": op, "gcd": str(g), "x": str(x), "y": str(y)}
    if op == "modinv" and a is not None and m is not None and m > 0:
        try:
            inv = pow(a, -1, m)
            return {"ok": True, "operation": op, "result": str(inv)}
        except ValueError:
            return {"ok": False, "error": "not_invertible_mod_m", "gcd": str(math.gcd(a, m))}
    if op == "is_prime" and n is not None:
        return {"ok": True, "operation": op, "n": str(n), "is_probable_prime": _is_probable_prime(n), "bits": n.bit_length()}
    if op == "iroot" and n is not None:
        k = int(args.get("k") or 3)
        root, exact = _iroot(n, k)
        return {"ok": True, "operation": op, "root": str(root), "exact": exact, "k": k}
    if op == "crt":
        rems = [_parse_int(x) for x in (args.get("remainders") or [])]
        mods = [_parse_int(x) for x in (args.get("moduli") or [])]
        if not rems or len(rems) != len(mods) or any(x is None for x in rems + mods):
            return {"ok": False, "error": "invalid_crt_arrays"}
        x_cur, m_cur = 0, 1
        for r_i, m_i in zip(rems, mods):
            assert r_i is not None and m_i is not None
            g, p, _ = _egcd(m_cur, m_i)
            if (r_i - x_cur) % g != 0:
                return {"ok": False, "error": "inconsistent_congruences"}
            lcm = (m_cur // g) * m_i
            x_cur = (x_cur + ((r_i - x_cur) // g) * p % (m_i // g) * m_cur) % lcm
            m_cur = lcm
        return {"ok": True, "operation": op, "solution": str(x_cur), "modulus": str(m_cur)}
    if op in ("small_factors", "totient") and n is not None and n > 0:
        temp = n
        factors: dict[int, int] = {}
        d = 2
        while d * d <= temp and d <= 200_000:
            while temp % d == 0:
                factors[d] = factors.get(d, 0) + 1
                temp //= d
            d += 1 if d == 2 else 2
        if temp > 1 and _is_probable_prime(temp):
            factors[temp] = factors.get(temp, 0) + 1
            temp = 1
        phi = None
        if temp == 1:
            phi_v = 1
            for pr, ex in factors.items():
                phi_v *= (pr - 1) * (pr ** (ex - 1))
            phi = str(phi_v)
        return {
            "ok": True,
            "operation": op,
            "factors": {str(k): v for k, v in sorted(factors.items())},
            "remaining_cofactor": str(temp),
            "totient": phi,
            "complete": temp == 1,
        }
    return {"ok": False, "error": f"unsupported_or_missing_args_for_math_op:{op}"}


def _handle_symbolic_compute(args: dict[str, Any]) -> dict[str, Any]:
    expr = str(args.get("expression") or "").strip()
    op = str(args.get("operation") or "eval").strip().lower()
    mod = _parse_int(args.get("modulus"))
    if not expr or len(expr) > 400:
        return {"ok": False, "error": "invalid_expression"}
    if op == "eval":
        try:
            tree = ast.parse(expr, mode="eval")
            val = _safe_eval_ast(tree, mod)
            return {"ok": True, "engine": "safe_ast", "result": str(val), "modulus": str(mod) if mod else None}
        except Exception as exc:
            return {"ok": False, "error": f"safe_ast_error:{exc}"}
    if "__" in expr or not re.fullmatch(r"[0-9A-Za-z_+\-*/^()., =]+", expr):
        return {"ok": False, "error": "expression_contains_disallowed_tokens"}
    try:
        import sympy as sp  # type: ignore
        var = sp.Symbol(str(args.get("variable") or "x"))
        allowed_locals = {var.name: var, "x": sp.Symbol("x"), "y": sp.Symbol("y"), "z": sp.Symbol("z")}
        parsed = sp.parsing.sympy_parser.parse_expr(
            expr,
            local_dict=allowed_locals,
            global_dict={"__builtins__": {}, "Integer": sp.Integer, "Rational": sp.Rational},
            evaluate=True,
        )
        if op == "simplify":
            res = sp.simplify(parsed)
        elif op == "factor":
            res = sp.factor(parsed, modulus=mod) if mod else sp.factor(parsed)
        elif op == "expand":
            res = sp.expand(parsed)
        elif op == "solve":
            res = sp.solve(parsed, var)
        else:
            return {"ok": False, "error": f"unknown_symbolic_op:{op}"}
        return {"ok": True, "engine": "sympy", "operation": op, "result": str(res)}
    except Exception as exc:
        return {"ok": False, "error": f"symbolic_unavailable_or_invalid:{str(exc)[:160]}"}


def _handle_constraint_solve(args: dict[str, Any]) -> dict[str, Any]:
    congs = args.get("congruences")
    if not congs:
        a = _parse_int(args.get("a"))
        b = _parse_int(args.get("b"))
        m = _parse_int(args.get("m"))
        if a is None or b is None or m is None or m <= 0:
            return {"ok": False, "error": "provide_a_b_m_or_congruences"}
        g = math.gcd(a, m)
        if b % g != 0:
            return {"ok": True, "satisfiable": False, "gcd": str(g), "solutions": []}
        a1, b1, m1 = (a // g) % (m // g), (b // g) % (m // g), m // g
        x0 = (b1 * pow(a1, -1, m1)) % m1
        sols = [str((x0 + k * m1) % m) for k in range(min(g, 16))]
        return {"ok": True, "satisfiable": True, "solution_count": g, "base_modulus": str(m1), "solutions_preview": sols}
    x_cur, m_cur = 0, 1
    for item in congs:
        if not isinstance(item, dict):
            return {"ok": False, "error": "invalid_congruence_item"}
        ri = _parse_int(item.get("r", item.get("b")))
        mi = _parse_int(item.get("m"))
        ai = _parse_int(item.get("a", 1))
        if ai is None or ri is None or mi is None or mi <= 0:
            return {"ok": False, "error": "invalid_congruence_fields"}
        g_a = math.gcd(ai, mi)
        if ri % g_a != 0:
            return {"ok": True, "satisfiable": False, "reason": "unsolvable_linear_term"}
        mi_eff = mi // g_a
        ri_eff = ((ri // g_a) * pow((ai // g_a) % mi_eff, -1, mi_eff)) % mi_eff
        g, p, _ = _egcd(m_cur, mi_eff)
        if (ri_eff - x_cur) % g != 0:
            return {"ok": True, "satisfiable": False, "reason": "inconsistent_crt_system"}
        lcm = (m_cur // g) * mi_eff
        x_cur = (x_cur + ((ri_eff - x_cur) // g) * p % (mi_eff // g) * m_cur) % lcm
        m_cur = lcm
    return {"ok": True, "satisfiable": True, "solution": str(x_cur), "modulus": str(m_cur)}


def _handle_encoding_detect(args: dict[str, Any]) -> dict[str, Any]:
    text = str(args.get("text") or "").strip()
    compact = re.sub(r"\s+", "", text)
    candidates: list[str] = []
    if re.fullmatch(r"[01]{8,}", compact) and len(compact) % 8 == 0:
        candidates.append("binary_ascii")
    if re.fullmatch(r"[0-9A-Fa-f]{4,}", compact) and len(compact) % 2 == 0:
        candidates.append("hex")
    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", compact) and len(compact) >= 4 and len(compact) % 4 == 0:
        candidates.append("base64")
    if re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", compact) and ("-" in compact or "_" in compact):
        candidates.append("base64url")
    if re.fullmatch(r"[A-Z2-7]+=*", compact) and len(compact) >= 8:
        candidates.append("base32")
    if re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{8,}", compact):
        candidates.append("base58_candidate")
    if re.fullmatch(r"[.\-/\s]+", text) and any(c in text for c in ".-"):
        candidates.append("morse")
    if re.fullmatch(r"[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*", compact):
        candidates.append("jwt_compact_jws")
    if "%" in text and re.search(r"%[0-9A-Fa-f]{2}", text):
        candidates.append("url_percent_encoding")
    if re.search(r"\\x[0-9A-Fa-f]{2}", text):
        candidates.append("hex_escape")
    if re.search(r"\\u[0-9A-Fa-f]{4}", text):
        candidates.append("unicode_escape")
    if not candidates and re.search(r"[A-Za-z]{4,}", text):
        candidates.append("plaintext_or_classical_cipher")
    return {
        "ok": True,
        "length": len(text),
        "compact_length": len(compact),
        "entropy_bits_per_byte": _shannon_entropy(text.encode("utf-8", errors="ignore")),
        "candidates": candidates,
    }


def _handle_hash_identify(args: dict[str, Any]) -> dict[str, Any]:
    d = str(args.get("digest") or "").strip()
    matches: list[dict[str, str]] = []
    if d.startswith(("$2a$", "$2b$", "$2y$")):
        matches.append({"name": "bcrypt", "confidence": "high"})
    elif d.startswith(("$argon2id$", "$argon2i$", "$argon2d$")):
        matches.append({"name": "Argon2", "confidence": "high"})
    elif d.startswith("$scrypt$"):
        matches.append({"name": "scrypt", "confidence": "high"})
    elif d.startswith(("$pbkdf2-", "pbkdf2_")):
        matches.append({"name": "PBKDF2", "confidence": "high"})
    elif d.startswith("$6$"):
        matches.append({"name": "SHA-512 crypt", "confidence": "high"})
    elif d.startswith("$5$"):
        matches.append({"name": "SHA-256 crypt", "confidence": "high"})
    elif re.fullmatch(r"[0-9A-Fa-f]+", d):
        by_len = {
            8: ["CRC32", "Adler-32"],
            32: ["MD5", "MD4", "NTLM", "RIPEMD-128"],
            40: ["SHA-1", "RIPEMD-160"],
            56: ["SHA-224", "SHA3-224"],
            64: ["SHA-256", "SHA3-256", "BLAKE2s-256", "BLAKE3"],
            96: ["SHA-384", "SHA3-384"],
            128: ["SHA-512", "SHA3-512", "BLAKE2b-512", "Whirlpool"],
        }
        for nm in by_len.get(len(d), []):
            matches.append({"name": nm, "confidence": "heuristic_length_only"})
    return {"ok": True, "length": len(d), "candidates": matches}


def _handle_cipher_analyze(args: dict[str, Any]) -> dict[str, Any]:
    ct = str(args.get("ciphertext") or "")
    letters = [c.upper() for c in ct if "A" <= c.upper() <= "Z"]
    n = len(letters)
    freq = collections.Counter(letters)
    ioc = round(sum(v * (v - 1) for v in freq.values()) / (n * (n - 1)), 5) if n > 1 else 0.0
    caesar_preview = []
    sample = ct[:80]
    for shift in (1, 3, 13, 19, 23):
        dec = "".join(
            chr((ord(ch) - 65 + shift) % 26 + 65) if "A" <= ch <= "Z"
            else chr((ord(ch) - 97 + shift) % 26 + 97) if "a" <= ch <= "z"
            else ch
            for ch in sample
        )
        caesar_preview.append({"shift": shift, "preview": dec})
    classification = (
        "monoalphabetic_or_plaintext_like" if ioc >= 0.058
        else "polyalphabetic_or_short_text" if ioc >= 0.042
        else "high_entropy_or_modern_cipher"
    )
    return {
        "ok": True,
        "alpha_count": n,
        "index_of_coincidence": ioc,
        "ioc_interpretation": classification,
        "top_frequencies": freq.most_common(10),
        "caesar_samples": caesar_preview,
    }


def _handle_asn1_cert_inspect(args: dict[str, Any]) -> dict[str, Any]:
    pem = str(args.get("pem_text") or "")
    ap = _safe_path(str(args.get("artifact_path") or ""))
    if not pem and ap and ap.is_file():
        pem = ap.read_bytes()[:65536].decode("utf-8", errors="ignore")
    blocks = re.findall(r"-----BEGIN ([A-Z0-9 ]+)-----(.*?)-----END \1-----", pem, re.S)
    parsed_blocks = []
    for label, b64 in blocks[:10]:
        raw = base64.b64decode(re.sub(r"\s+", "", b64), validate=False) if b64.strip() else b""
        is_private = "PRIVATE" in label
        parsed_blocks.append({
            "type": label,
            "der_length_bytes": len(raw),
            "sha256": hashlib.sha256(raw).hexdigest(),
            "first_tag_hex": f"0x{raw[0]:02x}" if raw else "",
            "contains_private_key_warning": is_private,
        })
    return {"ok": True, "block_count": len(parsed_blocks), "blocks": parsed_blocks}


def _handle_file_identify(args: dict[str, Any]) -> dict[str, Any]:
    hex_in = re.sub(r"\s+", "", str(args.get("hex_prefix") or "")).lower()
    raw = b""
    path_str = str(args.get("artifact_path") or "").strip()
    if path_str:
        p = _safe_path(path_str)
        if p is None:
            return {"ok": False, "error": "forbidden_or_invalid_path"}
        if not p.is_file():
            return {"ok": False, "error": f"file_not_found:{p.name}"}
        raw = p.read_bytes()
        hex_in = raw[:16].hex()
    matches = []
    try:
        from intelligence.protocol_format_refs import PROTOCOL_FORMAT_REFS
        for ref in PROTOCOL_FORMAT_REFS:
            mh = str(ref.get("magic_hex") or "").lower()
            if mh and hex_in.startswith(mh):
                matches.append({"ref_id": ref["ref_id"], "name": ref["name"], "spec": ref["spec_identifier"], "magic_hex": mh})
    except Exception:
        pass
    return {
        "ok": True,
        "magic_hex_prefix": hex_in[:32],
        "matches": matches,
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest() if raw else "",
        "entropy": _shannon_entropy(raw[:65536]) if raw else 0.0,
    }


def _handle_entropy_profile(args: dict[str, Any]) -> dict[str, Any]:
    p = _safe_path(str(args.get("artifact_path") or ""))
    if p is None or not p.is_file():
        return {"ok": False, "error": "artifact_not_found_or_forbidden"}
    win = max(32, min(65536, int(args.get("window_size") or 256)))
    max_w = max(1, min(256, int(args.get("max_windows") or 64)))
    data = p.read_bytes()[: win * max_w]
    windows = []
    for off in range(0, len(data), win):
        chunk = data[off : off + win]
        ent = _shannon_entropy(chunk)
        windows.append({"offset": off, "size": len(chunk), "entropy": ent, "high_entropy": ent >= 7.2})
    return {"ok": True, "size_scanned": len(data), "window_size": win, "overall_entropy": _shannon_entropy(data), "windows": windows}


def _handle_archive_inspect(args: dict[str, Any]) -> dict[str, Any]:
    p = _safe_path(str(args.get("artifact_path") or ""))
    if p is None or not p.is_file():
        return {"ok": False, "error": "archive_not_found_or_forbidden"}
    entries: list[dict[str, Any]] = []
    warnings: list[str] = []
    if zipfile.is_zipfile(p):
        with zipfile.ZipFile(p, "r") as zf:
            for info in zf.infolist()[:100]:
                ratio = round(info.file_size / max(1, info.compress_size), 2)
                if ".." in info.filename or info.filename.startswith("/"):
                    warnings.append(f"path_traversal_entry:{info.filename}")
                if ratio > 100 and info.file_size > 1_000_000:
                    warnings.append(f"high_compression_ratio:{info.filename}:{ratio}x")
                entries.append({"name": info.filename, "compressed": info.compress_size, "uncompressed": info.file_size, "ratio": ratio, "encrypted": bool(info.flag_bits & 0x1)})
        return {"ok": True, "archive_type": "zip", "entry_count": len(entries), "warnings": warnings, "entries": entries, "extracted": False}
    try:
        with tarfile.open(p, "r:*") as tf:
            for m in tf.getmembers()[:100]:
                if ".." in m.name or m.name.startswith("/"):
                    warnings.append(f"path_traversal_entry:{m.name}")
                if m.issym() or m.islnk():
                    warnings.append(f"link_entry:{m.name}->{m.linkname}")
                entries.append({"name": m.name, "size": m.size, "is_link": m.issym() or m.islnk()})
        return {"ok": True, "archive_type": "tar", "entry_count": len(entries), "warnings": warnings, "entries": entries, "extracted": False}
    except tarfile.TarError:
        return {"ok": False, "error": "unsupported_or_corrupt_archive"}


def _handle_binary_metadata(args: dict[str, Any]) -> dict[str, Any]:
    p = _safe_path(str(args.get("artifact_path") or ""))
    if p is None or not p.is_file():
        return {"ok": False, "error": "binary_not_found_or_forbidden"}
    raw = p.read_bytes()
    info: dict[str, Any] = {"ok": True, "size_bytes": len(raw), "sha256": hashlib.sha256(raw).hexdigest(), "format": "unknown"}
    if raw[:4] == b"\x7fELF" and len(raw) >= 20:
        ei_class = "ELF64" if raw[4] == 2 else "ELF32" if raw[4] == 1 else "unknown"
        ei_data = "little" if raw[5] == 1 else "big" if raw[5] == 2 else "unknown"
        fmt_ch = "<" if ei_data == "little" else ">"
        e_type, e_machine = struct.unpack_from(f"{fmt_ch}HH", raw, 16)
        info.update({"format": "ELF", "class": ei_class, "endian": ei_data, "e_type": e_type, "e_machine": e_machine})
    elif raw[:2] == b"MZ" and len(raw) >= 64:
        e_lfanew = struct.unpack_from("<I", raw, 0x3C)[0]
        is_pe = e_lfanew + 4 <= len(raw) and raw[e_lfanew : e_lfanew + 4] == b"PE\x00\x00"
        info.update({"format": "PE" if is_pe else "MZ_DOS", "e_lfanew": e_lfanew})
    elif raw[:4] == b"\x00asm" and len(raw) >= 8:
        info.update({"format": "WASM", "version": struct.unpack_from("<I", raw, 4)[0]})
    elif raw[:4] in (b"\xfe\xed\xfa\xcf", b"\xcf\xfa\xed\xfe", b"\xfe\xed\xfa\xce", b"\xce\xfa\xed\xfe"):
        info.update({"format": "Mach-O", "magic_hex": raw[:4].hex()})
    elif raw[:4] == b"dex\n":
        info.update({"format": "DEX", "dex_version": raw[4:7].decode("ascii", errors="ignore")})
    elif raw[:4] == b"\xca\xfe\xba\xbe" and len(raw) >= 8:
        minor, major = struct.unpack_from(">HH", raw, 4)
        info.update({"format": "JVM_CLASS_OR_FAT_MACHO", "minor": minor, "major": major})
    return info


def _handle_disassembly_interpret(args: dict[str, Any]) -> dict[str, Any]:
    txt = str(args.get("disasm_text") or "")
    funcs = re.findall(r"^[0-9a-fA-F]+\s+<([^>]+)>:", txt, re.M)[:40]
    calls = sorted(set(re.findall(r"\b(?:callq?|bl|jal)\b[^<\r\n]*<([^>]+)>", txt)))[:40]
    xor_ops = len(re.findall(r"\bxor[lqbw]?\b", txt, re.I))
    cmp_ops = len(re.findall(r"\b(?:cmp|test)[lqbw]?\b", txt, re.I))
    loop_hints = len(re.findall(r"\b(?:jne|jnz|jl|jle|loop|b\.ne)\b", txt, re.I))
    return {"ok": True, "functions": funcs, "call_targets": calls, "xor_instruction_count": xor_ops, "cmp_test_count": cmp_ops, "branch_loop_hints": loop_hints}


def _handle_debugger_evidence(args: dict[str, Any]) -> dict[str, Any]:
    txt = str(args.get("trace_text") or "")
    regs = dict(re.findall(r"\b(rax|rbx|rcx|rdx|rsi|rdi|rbp|rsp|rip|pc|sp|x0|x1)\s+0x([0-9a-fA-F]+)", txt, re.I))
    frames = re.findall(r"^#\d+\s+[^\r\n]+", txt, re.M)[:20]
    signals = sorted(set(re.findall(r"\b(SIGSEGV|SIGABRT|SIGILL|SIGFPE|SIGTRAP|SIGBUS)\b", txt)))
    hints = []
    if "stack smashing detected" in txt.lower():
        hints.append("stack_canary_triggered")
    if "0x41414141" in txt.lower():
        hints.append("repeated_ascii_pattern_in_state")
    return {"ok": True, "registers": {k.lower(): f"0x{v}" for k, v in regs.items()}, "backtrace_frames": frames, "signals": signals, "diagnostic_hints": hints}


def _handle_source_code_audit(args: dict[str, Any]) -> dict[str, Any]:
    code = str(args.get("code") or "")
    findings: list[dict[str, Any]] = []
    checks = (
        ("unsafe_eval_exec", r"\b(?:eval|exec)\s*\(", "CWE-95", "Avoid dynamic eval/exec on untrusted input."),
        ("unsafe_pickle", r"\bpickle\.loads?\s*\(", "CWE-502", "Avoid pickle deserialization of untrusted bytes; use JSON/safetensors."),
        ("unsafe_yaml_load", r"\byaml\.load\s*\((?![^)]*SafeLoader)", "CWE-502", "Use yaml.safe_load() instead of yaml.load()."),
        ("shell_true_subprocess", r"subprocess\.[a-z_]+\([^)]*shell\s*=\s*True", "CWE-78", "Pass explicit argument list with shell=False."),
        ("sql_string_concat", r"(?:SELECT|INSERT|UPDATE|DELETE)[^\n]{0,80}(?:\+|%s\s*%|\.format\(|f['\"])", "CWE-89", "Use parameterized queries instead of string interpolation."),
        ("weak_hash_md5_sha1", r"hashlib\.(?:md5|sha1)\s*\(", "CWE-328", "Prefer SHA-256/BLAKE3 for integrity or Argon2 for passwords."),
        ("dom_innerhtml", r"\.innerHTML\s*=", "CWE-79", "Prefer textContent or sanitized DOM insertion."),
    )
    for fid, pat, cwe, rem in checks:
        for m in re.finditer(pat, code, re.I):
            line_no = code[: m.start()].count("\n") + 1
            findings.append({"rule": fid, "cwe": cwe, "line": line_no, "remediation": rem})
    if any(rx.search(code) for rx in _SECRET_REDACT_PATTERNS):
        findings.append({"rule": "hardcoded_secret_literal", "cwe": "CWE-798", "line": 0, "remediation": "Move secrets to env/KMS; secret value redacted."})
    return {"ok": True, "language": str(args.get("language") or "auto"), "finding_count": len(findings), "findings": findings[:50]}


def _handle_deobfuscate_script(args: dict[str, Any]) -> dict[str, Any]:
    txt = str(args.get("script_text") or "")
    hex_esc = re.findall(r"(?:\\x[0-9a-fA-F]{2}){4,}", txt)[:10]
    decoded_hex = []
    for h in hex_esc:
        try:
            decoded_hex.append(bytes.fromhex(h.replace("\\x", "")).decode("utf-8", errors="ignore")[:160])
        except ValueError:
            pass
    b64_blobs = re.findall(r"[A-Za-z0-9+/]{24,}={0,2}", txt)[:10]
    decoded_b64 = []
    for b in b64_blobs:
        try:
            d = base64.b64decode(b, validate=False)
            if d and sum(32 <= x <= 126 for x in d) / len(d) >= 0.75:
                decoded_b64.append(_redact_text(d.decode("ascii", errors="ignore")[:160]))
        except Exception:
            pass
    chr_calls = [int(x) for x in re.findall(r"\bchr\s*\(\s*(\d{1,3})\s*\)", txt)[:128] if 32 <= int(x) <= 126]
    return {
        "ok": True,
        "hex_strings_decoded": decoded_hex,
        "base64_strings_decoded": decoded_b64,
        "chr_sequence_preview": "".join(chr(c) for c in chr_calls),
        "executed": False,
    }


def _handle_document_analyze(args: dict[str, Any]) -> dict[str, Any]:
    p = _safe_path(str(args.get("artifact_path") or ""))
    if p is None or not p.is_file():
        return {"ok": False, "error": "document_not_found_or_forbidden"}
    raw = p.read_bytes()
    if raw[:5] == b"%PDF-":
        keywords = ("/JS", "/JavaScript", "/OpenAction", "/AA", "/EmbeddedFile", "/ObjStm", "/URI", "/AcroForm")
        counts = {k: raw.count(k.encode("ascii")) for k in keywords}
        eof_idx = raw.rfind(b"%%EOF")
        overlay = len(raw) - (eof_idx + 5) if eof_idx >= 0 else 0
        return {"ok": True, "doc_type": "pdf", "pdf_version": raw[:8].decode("ascii", errors="ignore").strip(), "keyword_counts": counts, "trailing_bytes_after_eof": max(0, overlay)}
    if zipfile.is_zipfile(p):
        with zipfile.ZipFile(p, "r") as zf:
            names = zf.namelist()
        has_macros = any("vbaproject.bin" in n.lower() for n in names)
        return {"ok": True, "doc_type": "ooxml_zip", "entry_count": len(names), "contains_vba_macro": has_macros, "sample_entries": names[:30]}
    return {"ok": True, "doc_type": "unknown", "size_bytes": len(raw), "magic_hex": raw[:8].hex()}


def _handle_image_analyze(args: dict[str, Any]) -> dict[str, Any]:
    p = _safe_path(str(args.get("artifact_path") or ""))
    if p is None or not p.is_file():
        return {"ok": False, "error": "image_not_found_or_forbidden"}
    raw = p.read_bytes()
    if raw[:8] == b"\x89PNG\r\n\x1a\n":
        chunks = []
        crc_errors = []
        pos = 8
        iend_end = len(raw)
        while pos + 8 <= len(raw):
            ln = struct.unpack_from(">I", raw, pos)[0]
            ctype = raw[pos + 4 : pos + 8].decode("ascii", errors="replace")
            if pos + 12 + ln > len(raw):
                crc_errors.append(f"truncated_chunk:{ctype}")
                break
            payload = raw[pos + 8 : pos + 8 + ln]
            stored_crc = struct.unpack_from(">I", raw, pos + 8 + ln)[0]
            calc_crc = zlib.crc32(raw[pos + 4 : pos + 8 + ln]) & 0xFFFFFFFF
            if stored_crc != calc_crc:
                crc_errors.append(f"crc_mismatch:{ctype}@{pos}")
            chunks.append({"type": ctype, "length": ln, "offset": pos})
            pos += 12 + ln
            if ctype == "IEND":
                iend_end = pos
                break
        return {"ok": True, "format": "png", "chunk_count": len(chunks), "chunks": chunks[:40], "crc_errors": crc_errors, "eof_overlay_bytes": max(0, len(raw) - iend_end)}
    if raw[:3] == b"\xff\xd8\xff":
        eoi = raw.rfind(b"\xff\xd9")
        markers = [f"0xff{b:02x}" for b in re.findall(rb"\xff([\xc0-\xcf\xda\xdb\xc4\xe0-\xef\xfe])", raw[:65536])]
        return {"ok": True, "format": "jpeg", "markers_preview": markers[:40], "eof_overlay_bytes": max(0, len(raw) - (eoi + 2)) if eoi >= 0 else 0}
    if raw[:2] == b"BM" and len(raw) >= 26:
        fsize = struct.unpack_from("<I", raw, 2)[0]
        w, h = struct.unpack_from("<ii", raw, 18)
        return {"ok": True, "format": "bmp", "declared_size": fsize, "actual_size": len(raw), "width": w, "height": h, "size_mismatch": fsize != len(raw)}
    return {"ok": True, "format": "other", "magic_hex": raw[:8].hex(), "size_bytes": len(raw)}


def _handle_audio_analyze(args: dict[str, Any]) -> dict[str, Any]:
    p = _safe_path(str(args.get("artifact_path") or ""))
    if p is None or not p.is_file():
        return {"ok": False, "error": "audio_not_found_or_forbidden"}
    raw = p.read_bytes()
    if raw[:4] != b"RIFF" or raw[8:12] != b"WAVE":
        return {"ok": True, "format": "non_wav", "magic_hex": raw[:12].hex(), "size_bytes": len(raw)}
    try:
        with wave.open(io.BytesIO(raw), "rb") as wf:
            ch = wf.getnchannels()
            sw = wf.getsampwidth()
            fr = wf.getframerate()
            nf = wf.getnframes()
            sample_bytes = wf.readframes(min(nf, 8192))
        ones = sum(b & 1 for b in sample_bytes)
        lsb_ratio = round(ones / max(1, len(sample_bytes)), 4)
        return {
            "ok": True,
            "format": "wav",
            "channels": ch,
            "sample_width_bytes": sw,
            "frame_rate_hz": fr,
            "frame_count": nf,
            "duration_sec": round(nf / max(1, fr), 3),
            "lsb_ones_ratio": lsb_ratio,
        }
    except wave.Error as exc:
        return {"ok": False, "error": f"wav_parse_error:{exc}"}


def _handle_metadata_extract(args: dict[str, Any]) -> dict[str, Any]:
    p = _safe_path(str(args.get("artifact_path") or ""))
    if p is None or not p.is_file():
        return {"ok": False, "error": "artifact_not_found_or_forbidden"}
    raw = p.read_bytes()
    xmp = re.findall(rb"<x:xmpmeta.*?</x:xmpmeta>", raw, re.S)
    text_chunks = re.findall(rb"(?:tEXt|iTXt)([A-Za-z0-9 _-]{1,40}\x00[ -~]{1,120})", raw)
    return {
        "ok": True,
        "name": p.name,
        "size_bytes": len(raw),
        "sha256": hashlib.sha256(raw).hexdigest(),
        "has_exif_marker": b"Exif\x00\x00" in raw,
        "xmp_block_count": len(xmp),
        "png_text_snippets": [_redact_text(t.replace(b"\x00", b": ").decode("ascii", errors="ignore")) for t in text_chunks[:20]],
    }


def _handle_memory_artifact(args: dict[str, Any]) -> dict[str, Any]:
    txt = str(args.get("text_output") or "")
    ap = _safe_path(str(args.get("artifact_path") or ""))
    if not txt and ap and ap.is_file():
        txt = re.findall(rb"[ -~]{6,120}", ap.read_bytes()[:262144])
        txt = "\n".join(x.decode("ascii", errors="ignore") for x in txt[:200])
    urls = sorted(set(re.findall(r"https?://[^\s'\"<>]+", txt)))[:25]
    procs = re.findall(r"^\s*(\d+)\s+(\d+)\s+([A-Za-z0-9_.\-]+\.(?:exe|sh|py|elf|bin))", txt, re.M | re.I)[:40]
    return {"ok": True, "url_count": len(urls), "urls": urls, "process_rows": [{"pid": a, "ppid": b, "name": c} for a, b, c in procs]}


def _handle_filesystem_analyze(args: dict[str, Any]) -> dict[str, Any]:
    fls_txt = str(args.get("fls_output") or "")
    mmls_txt = str(args.get("mmls_output") or "")
    sector = max(512, int(args.get("sector_size") or 512))
    deleted = []
    for ln in fls_txt.splitlines():
        if re.match(r"^[rdvl/-]+\s+\*\s+", ln.strip()):
            deleted.append(ln.strip()[:160])
    partitions = []
    for ln in mmls_txt.splitlines():
        m = re.match(r"^\s*\d+:\s+\S+\s+(\d+)\s+(\d+)\s+(\d+)\s+(.+)$", ln)
        if m:
            start_s = int(m.group(1))
            partitions.append({"start_sector": start_s, "byte_offset": start_s * sector, "sectors": int(m.group(3)), "description": m.group(4).strip()})
    return {"ok": True, "deleted_entry_count": len(deleted), "deleted_entries": deleted[:40], "partitions": partitions[:20], "sector_size": sector}


def _handle_pcap_filter_guide(args: dict[str, Any]) -> dict[str, Any]:
    intent = str(args.get("intent") or "").strip().lower()
    proto = str(args.get("protocol") or "").strip().lower()
    guides = {
        "dns_exfil": ("dns.qry.name && (dns.qry.type == 16 || dns.qry.name.len > 40)", "Inspect long encoded subdomain labels and TXT responses."),
        "http_post": ("http.request.method == \"POST\"", "Review submitted form/JSON bodies after stream follow."),
        "tls_sni": ("tls.handshake.extensions_server_name", "Extract queried TLS SNI hostnames without decrypting payload."),
        "icmp_payload": ("icmp && data.len > 0", "Check echo request/reply payloads for covert bytes."),
        "tcp_reset": ("tcp.flags.reset == 1", "Identify abruptly terminated flows or port probing."),
        "ftp_transfer": ("ftp || ftp-data", "Correlate PASV/RETR commands with dynamic data streams."),
        "usb_hid": ("usb.capdata || usbhid.data", "Extract HID report bytes for offline keycode mapping."),
    }
    if intent in guides:
        flt, note = guides[intent]
        return {"ok": True, "intent": intent, "display_filter": flt, "note": note}
    if proto:
        return {"ok": True, "protocol": proto, "display_filter": re.sub(r"[^a-z0-9_.-]", "", proto), "note": "Pass with `tshark -r file.pcap -Y <filter>`."}
    return {"ok": True, "available_guides": {k: {"filter": v[0], "note": v[1]} for k, v in guides.items()}}


def _handle_http_evidence(args: dict[str, Any]) -> dict[str, Any]:
    raw = str(args.get("raw_http") or "")
    har = args.get("har_json")
    headers: dict[str, str] = {}
    if raw:
        for ln in raw.splitlines()[1:]:
            if not ln.strip():
                break
            if ":" in ln:
                k, v = ln.split(":", 1)
                kl = k.strip().lower()
                headers[kl] = "[REDACTED]" if kl in ("authorization", "cookie", "set-cookie", "x-api-key") else _redact_text(v.strip())
    elif isinstance(har, dict):
        entries = (har.get("log") or {}).get("entries") or []
        return {"ok": True, "har_entry_count": len(entries), "note": "Cookies/Authorization headers should be redacted before sharing HAR files."}
    missing = [h for h in ("content-security-policy", "strict-transport-security", "x-content-type-options") if h not in headers]
    cl_te = "content-length" in headers and "transfer-encoding" in headers
    return {"ok": True, "header_count": len(headers), "headers_redacted": headers, "missing_hardening_headers": missing, "cl_te_ambiguity_risk": cl_te}


def _handle_graphql_inspect(args: dict[str, Any]) -> dict[str, Any]:
    sj = args.get("schema_json")
    sdl = str(args.get("sdl_text") or "")
    mutations: list[str] = []
    sensitive: list[str] = []
    if isinstance(sj, dict):
        schema = sj.get("__schema") or (sj.get("data") or {}).get("__schema") or sj
        for t in schema.get("types") or []:
            if not isinstance(t, dict):
                continue
            tname = str(t.get("name") or "")
            if tname.lower() == "mutation":
                mutations.extend(str(f.get("name")) for f in (t.get("fields") or []) if isinstance(f, dict))
            for f in t.get("fields") or []:
                fn = str(f.get("name") or "") if isinstance(f, dict) else ""
                if any(k in fn.lower() for k in ("password", "secret", "token", "admin", "private", "key")):
                    sensitive.append(f"{tname}.{fn}")
    elif sdl:
        mutations.extend(re.findall(r"^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*\(", sdl, re.M)[:30])
        sensitive.extend(sorted(set(re.findall(r"\b(?:password|secret|token|apiKey|privateKey)\b", sdl, re.I))))
    return {"ok": True, "mutation_count": len(mutations), "mutations": mutations[:40], "sensitive_fields": sensitive[:40], "introspection_exposed": isinstance(sj, dict)}


def _handle_api_spec_inspect(args: dict[str, Any]) -> dict[str, Any]:
    spec = args.get("spec")
    if not isinstance(spec, dict):
        return {"ok": False, "error": "spec_must_be_object"}
    paths = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
    global_sec = spec.get("security")
    unauth_routes = []
    id_param_routes = []
    deprecated = []
    for path, methods in paths.items():
        if "{" in str(path):
            id_param_routes.append(str(path))
        if not isinstance(methods, dict):
            continue
        for m, meta in methods.items():
            if not isinstance(meta, dict) or m.lower() not in ("get", "post", "put", "patch", "delete"):
                continue
            if meta.get("deprecated"):
                deprecated.append(f"{m.upper()} {path}")
            sec = meta.get("security", global_sec)
            if not sec:
                unauth_routes.append(f"{m.upper()} {path}")
    return {"ok": True, "path_count": len(paths), "unauthenticated_routes": unauth_routes[:40], "object_id_routes": id_param_routes[:40], "deprecated_routes": deprecated[:30]}


def _handle_sqlite_analyze(args: dict[str, Any]) -> dict[str, Any]:
    p = _safe_path(str(args.get("db_path") or ""))
    if p is None or not p.is_file():
        return {"ok": False, "error": "sqlite_not_found_or_forbidden"}
    sample_lim = max(0, min(10, int(args.get("sample_limit") or 3)))
    uri = f"file:{p.resolve()}?mode=ro"
    conn = None
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=3.0)
        tables = conn.execute("SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'").fetchall()
        out_tables = []
        for nm, ddl in tables[:40]:
            cnt = conn.execute(f'SELECT count(*) FROM "{nm.replace(chr(34), chr(34)*2)}"').fetchone()[0]
            rows = []
            if sample_lim > 0:
                cur = conn.execute(f'SELECT * FROM "{nm.replace(chr(34), chr(34)*2)}" LIMIT ?', (sample_lim,))
                rows = [[_redact_text(str(v)[:100]) for v in r] for r in cur.fetchall()]
            out_tables.append({"name": nm, "row_count": int(cnt), "sql": str(ddl or "")[:240], "sample_rows": rows})
        return {
            "ok": True,
            "mode": "ro",
            "table_count": len(out_tables),
            "wal_companion_present": p.with_name(p.name + "-wal").exists(),
            "tables": out_tables,
        }
    except sqlite3.Error as exc:
        return {"ok": False, "error": f"sqlite_readonly_error:{str(exc)[:160]}"}
    finally:
        if conn is not None:
            conn.close()


def _handle_git_history(args: dict[str, Any]) -> dict[str, Any]:
    log_text = str(args.get("log_text") or "")
    secret_hits = sum(len(rx.findall(log_text)) for rx in _SECRET_REDACT_PATTERNS)
    commits = re.findall(r"^commit\s+([0-9a-f]{7,40})", log_text, re.M)[:40]
    deleted_files = re.findall(r"^deleted file mode.*\n---\s+a/(.+)$", log_text, re.M)[:30]
    repo_info: dict[str, Any] = {}
    rd = str(args.get("repo_dir") or "").strip()
    if rd:
        p = _safe_path(rd)
        if p and p.is_dir():
            git_dir = p / ".git" if (p / ".git").is_dir() else p
            head_f = git_dir / "HEAD"
            if head_f.is_file():
                repo_info["head"] = head_f.read_text(encoding="utf-8", errors="ignore").strip()[:120]
            repo_info["has_objects_dir"] = (git_dir / "objects").is_dir()
            repo_info["has_logs_dir"] = (git_dir / "logs").is_dir()
    return {"ok": True, "commit_count": len(commits), "commits": commits, "deleted_files": deleted_files, "secret_pattern_hits_redacted": secret_hits, "repo_metadata": repo_info, "hooks_executed": False}


def _handle_knowledge_stats() -> dict[str, Any]:
    out: dict[str, Any] = {"ok": True}
    try:
        from intelligence.knowledge_retrieval import CTFKnowledgeRetriever
        out["knowledge"] = CTFKnowledgeRetriever().knowledge_stats()
    except Exception as exc:
        out["knowledge_error"] = str(exc)[:120]
    try:
        from intelligence.github_repo_intelligence import repo_stats
        rs = repo_stats(detect_installed=False)
        out["repos_total"] = rs["total_repos"]
        out["repos_by_status"] = rs["by_status"]
    except Exception:
        pass
    try:
        from intelligence.tool_intelligence import tool_stats
        out["tools_total"] = tool_stats()["total_tools"]
    except Exception:
        pass
    out["mcp_tools_total"] = 15 + len(EXTENDED_MCP_TOOLS_SCHEMA)
    out["mcp_domains_total"] = len(MCP_DOMAINS)
    return out


def _handle_educational_research(args: dict[str, Any]) -> dict[str, Any]:
    topic = str(args.get("topic") or "").strip()
    cat = str(args.get("category") or "").strip()
    lvl = max(1, min(3, int(args.get("level") or 1)))
    sources = ["picoCTF", "CryptoHack", "pwn.college", "PortSwigger Web Security Academy", "OWASP CheatSheetSeries", "IETF RFCs"]
    skills_preview = []
    try:
        from intelligence.skills_catalog import recommend_skills_for_clues
        for s in recommend_skills_for_clues(topic, category=cat or None, limit=3):
            skills_preview.append({"skill_id": s["skill_id"], "title": s["title"], "defensive_takeaway": s["defensive_takeaway"]})
    except Exception:
        pass
    hint_templates = {
        1: f"Start by identifying the file format, protocol layer, or mathematical structure behind '{topic}' using read-only triage.",
        2: f"Compare observed headers, parameters, or artifacts against the canonical RFC/spec for '{topic}' and look for anomalies.",
        3: f"Form one falsifiable hypothesis for '{topic}', verify it with a second independent parser or exact check, and record the defensive fix.",
    }
    return {"ok": True, "topic": topic, "spoiler_free": True, "level": lvl, "progressive_hint": hint_templates[lvl], "recommended_skills": skills_preview, "public_sources": sources}


def _handle_classify_challenge(args: dict[str, Any]) -> dict[str, Any]:
    from intelligence.classification_engine import ChallengeClassificationEngine
    cls = ChallengeClassificationEngine().classify(
        str(args.get("title") or ""),
        str(args.get("description") or ""),
        args.get("artifacts") or [],
        target_url=str(args.get("target_url") or ""),
    )
    return {"ok": True, "classification": cls}


def _handle_lookup_skill(args: dict[str, Any]) -> dict[str, Any]:
    from intelligence.skills_catalog import get_skill, list_skills, recommend_skills_for_clues
    sid = str(args.get("skill_id") or "").strip()
    if sid:
        sk = get_skill(sid)
        return {"ok": sk is not None, "skill": sk}
    q = str(args.get("query") or "").strip()
    cat = str(args.get("category") or "").strip() or None
    lim = max(1, min(25, int(args.get("limit") or 6)))
    hits = recommend_skills_for_clues(q, category=cat, limit=lim) if q else list_skills(category=cat)[:lim]
    return {"ok": True, "count": len(hits), "skills": hits}


def _handle_discover_specialists(args: dict[str, Any]) -> dict[str, Any]:
    try:
        from intelligence.specialist_registry_236 import build_default_registry
        reg = build_default_registry()
        q = str(args.get("query") or "").strip()
        div = str(args.get("division") or "").strip() or None
        ver_only = bool(args.get("verifiers_only", False))
        lim = max(1, min(30, int(args.get("limit") or 8)))
        if ver_only:
            items = list(reg.list_verifiers())[:lim]
        elif q:
            items = reg.search(q, division=div, limit=lim)
        else:
            items = reg.list_by_division(div)[:lim] if div else reg.all()[:lim]
        return {
            "ok": True,
            "count": len(items),
            "specialists": [
                {
                    "id": getattr(p, "specialist_id", str(p)),
                    "name": getattr(p, "name", ""),
                    "division": getattr(p, "division", ""),
                    "can_verify_flags": bool(getattr(p, "can_verify_flags", False)),
                }
                for p in items
            ],
        }
    except Exception as exc:
        return {"ok": False, "error": f"specialist_registry_unavailable:{str(exc)[:120]}"}


def _handle_lookup_repos(args: dict[str, Any]) -> dict[str, Any]:
    from intelligence.github_repo_intelligence import get_repo, repo_stats, search_repos
    if args.get("stats_only"):
        return {"ok": True, "stats": repo_stats(detect_installed=False)}
    rid = str(args.get("repo_id") or "").strip()
    if rid:
        rec = get_repo(rid)
        return {"ok": rec is not None, "repo": rec}
    hits = search_repos(str(args.get("query") or ""), domain=str(args.get("domain") or "").strip() or None, limit=int(args.get("limit") or 10))
    return {"ok": True, "count": len(hits), "repos": hits}


def _handle_parse_tool_output(args: dict[str, Any]) -> dict[str, Any]:
    from intelligence.tool_intelligence import parse_tool_output
    return {"ok": True, **parse_tool_output(str(args.get("tool_name") or ""), str(args.get("stdout") or ""), str(args.get("stderr") or ""))}


def _handle_graph_query(args: dict[str, Any]) -> dict[str, Any]:
    from intelligence.unified_intelligence_graph import UnifiedIntelligenceGraph
    g = UnifiedIntelligenceGraph()
    act = str(args.get("action") or "search").strip().lower()
    if act == "stats":
        return {"ok": True, "stats": g.graph_stats()}
    if act == "dedup":
        return {"ok": True, "dedup": g.detect_duplicate_records()}
    if act == "traverse":
        nid = str(args.get("node_id") or "").strip()
        if not nid:
            return {"ok": False, "error": "missing_node_id"}
        return {"ok": True, **g.traverse(nid, max_depth=max(1, min(5, int(args.get("max_depth") or 3))))}
    hits = g.search(
        str(args.get("query") or ""),
        node_type=str(args.get("node_type") or "").strip() or None,
        category=str(args.get("category") or "").strip() or None,
        limit=max(1, min(30, int(args.get("limit") or 12))),
    )
    return {"ok": True, "count": len(hits), "nodes": hits}


def _handle_graph_context(args: dict[str, Any]) -> dict[str, Any]:
    from intelligence.unified_intelligence_graph import UnifiedIntelligenceGraph
    g = UnifiedIntelligenceGraph()
    ctx = g.build_compact_prompt_context(
        str(args.get("challenge_id") or "CHAL-MCP"),
        title=str(args.get("title") or ""),
        description=str(args.get("description") or ""),
        category=str(args.get("category") or ""),
        max_tokens=max(100, min(4000, int(args.get("max_tokens") or 1000))),
    )
    return {"ok": True, **ctx}


def _handle_ttp_lookup(args: dict[str, Any]) -> dict[str, Any]:
    q = str(args.get("query") or "").strip()
    cat = str(args.get("category") or "").strip()
    lim = max(1, min(25, int(args.get("limit") or 8)))
    try:
        import intelligence.ttp_taxonomy as ttp_mod  # type: ignore
        if hasattr(ttp_mod, "search_ttps"):
            hits = ttp_mod.search_ttps(q or cat, limit=lim)
            return {"ok": True, "source": "ttp_taxonomy", "count": len(hits), "ttps": hits}
    except Exception:
        pass
    # Graceful offline defensive taxonomy fallback while sibling modules evolve
    fallback = [
        {"ttp_id": "TTP-DEF-001", "framework": "OWASP-Web", "category": "web_security", "name": "Input Encoding & Parameterization Boundary"},
        {"ttp_id": "TTP-DEF-002", "framework": "OWASP-API", "category": "api_security", "name": "JWT/OAuth Algorithm & Claim Validation"},
        {"ttp_id": "TTP-DEF-003", "framework": "RFC-Crypto", "category": "cryptography", "name": "Cryptographic Parameter & Mode Verification"},
        {"ttp_id": "TTP-DEF-004", "framework": "ATT&CK-DFIR", "category": "digital_forensics", "name": "Artifact Integrity & Timeline Reconstruction"},
        {"ttp_id": "TTP-DEF-005", "framework": "MITRE-ATLAS", "category": "ai_security", "name": "Prompt-Boundary & Tool-Allowlist Isolation"},
    ]
    ql = (q or cat).lower()
    matched = [f for f in fallback if not ql or ql in f["name"].lower() or ql in f["category"].lower()]
    return {"ok": True, "source": "static_fallback", "count": len(matched), "ttps": matched[:lim]}


def _handle_contradiction_check(args: dict[str, Any]) -> dict[str, Any]:
    ev = args.get("evidence") or []
    if not isinstance(ev, list):
        return {"ok": False, "error": "evidence_must_be_list"}
    by_topic: dict[str, list[tuple[int, str]]] = {}
    for i, item in enumerate(ev):
        if isinstance(item, dict):
            t = str(item.get("topic") or "").strip().lower()
            c = str(item.get("claim") or "").strip()
            if t and c:
                by_topic.setdefault(t, []).append((i, c))
    conflicts = []
    for t, rows in by_topic.items():
        uniq = sorted({c for _, c in rows})
        if len(uniq) > 1:
            conflicts.append({"topic": t, "claims": uniq, "indices": [i for i, _ in rows]})
    return {"ok": True, "conflict_count": len(conflicts), "conflicts": conflicts}


def _handle_evidence_timeline(args: dict[str, Any]) -> dict[str, Any]:
    ev = args.get("events") or []
    if not isinstance(ev, list):
        return {"ok": False, "error": "events_must_be_list"}
    norm = []
    for i, item in enumerate(ev):
        if not isinstance(item, dict):
            continue
        norm.append({
            "index": i,
            "timestamp": str(item.get("timestamp") or item.get("ts") or ""),
            "source": str(item.get("source") or "unknown"),
            "summary": _redact_text(str(item.get("summary") or item.get("message") or "")[:240]),
        })
    norm.sort(key=lambda r: (r["timestamp"] == "", r["timestamp"], r["index"]))
    return {"ok": True, "event_count": len(norm), "timeline": norm}


def _handle_verify_provenance(args: dict[str, Any]) -> dict[str, Any]:
    val = str(args.get("candidate_value") or "").strip()
    ev_ids = [str(e) for e in (args.get("evidence_ids") or []) if str(e).strip()]
    src = str(args.get("source") or "").strip()
    method = str(args.get("discovery_method") or "").strip()
    try:
        from intelligence.flag_validator import mask_flag_value
        masked = mask_flag_value(val)
    except Exception:
        masked = val[:4] + "***" if len(val) > 4 else "***"
    decoys = [w for w in ("example", "placeholder", "fake", "decoy", "sample", "your_flag") if w in val.lower()]
    score = (
        (0.3 if src else 0.0)
        + (0.3 if method else 0.0)
        + (0.4 if len(set(ev_ids)) >= 1 else 0.0)
        - (0.5 if decoys else 0.0)
    )
    return {
        "ok": True,
        "candidate_masked": masked,
        "unique_evidence_refs": len(set(ev_ids)),
        "has_source": bool(src),
        "has_method": bool(method),
        "decoy_indicators": decoys,
        "provenance_score": round(max(0.0, min(1.0, score)), 2),
        "independent_verification_required": True,
    }


def _handle_benchmark_evaluate(args: dict[str, Any]) -> dict[str, Any]:
    preds = args.get("predictions") or []
    if not preds and str(args.get("mode") or "") == "assurance_summary":
        try:
            from intelligence.benchmark_assurance import BenchmarkAssuranceEngine  # type: ignore
            return {"ok": True, "engine": "benchmark_assurance", "available": bool(BenchmarkAssuranceEngine)}
        except Exception:
            return {"ok": True, "engine": "metrics_only", "available": True}
    tp = fp = fn = tn = 0
    for row in preds:
        if not isinstance(row, dict):
            continue
        y = bool(row.get("expected"))
        p = bool(row.get("predicted"))
        if y and p:
            tp += 1
        elif not y and p:
            fp += 1
        elif y and not p:
            fn += 1
        else:
            tn += 1
    prec = tp / (tp + fp) if (tp + fp) else 0.0
    rec = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * prec * rec / (prec + rec)) if (prec + rec) else 0.0
    return {
        "ok": True,
        "total": tp + fp + fn + tn,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "precision": round(prec, 4),
        "recall": round(rec, 4),
        "f1": round(f1, 4),
        "accuracy": round((tp + tn) / max(1, tp + fp + fn + tn), 4),
    }


def dispatch_extended_tool(name: str, args: dict[str, Any]) -> dict[str, Any]:
    """Dispatch any of the 41 extended MCP tools cleanly without side effects."""
    handlers = {
        "ctf_math_reasoning": lambda: _handle_math_reasoning(args),
        "ctf_symbolic_compute": lambda: _handle_symbolic_compute(args),
        "ctf_constraint_solve": lambda: _handle_constraint_solve(args),
        "ctf_encoding_detect": lambda: _handle_encoding_detect(args),
        "ctf_hash_identify": lambda: _handle_hash_identify(args),
        "ctf_cipher_analyze": lambda: _handle_cipher_analyze(args),
        "ctf_asn1_cert_inspect": lambda: _handle_asn1_cert_inspect(args),
        "ctf_file_identify": lambda: _handle_file_identify(args),
        "ctf_entropy_profile": lambda: _handle_entropy_profile(args),
        "ctf_archive_inspect": lambda: _handle_archive_inspect(args),
        "ctf_binary_metadata": lambda: _handle_binary_metadata(args),
        "ctf_disassembly_interpret": lambda: _handle_disassembly_interpret(args),
        "ctf_debugger_evidence_interpret": lambda: _handle_debugger_evidence(args),
        "ctf_source_code_audit": lambda: _handle_source_code_audit(args),
        "ctf_deobfuscate_script": lambda: _handle_deobfuscate_script(args),
        "ctf_document_analyze": lambda: _handle_document_analyze(args),
        "ctf_image_analyze": lambda: _handle_image_analyze(args),
        "ctf_audio_analyze": lambda: _handle_audio_analyze(args),
        "ctf_metadata_extract": lambda: _handle_metadata_extract(args),
        "ctf_memory_artifact_analyze": lambda: _handle_memory_artifact(args),
        "ctf_filesystem_analyze": lambda: _handle_filesystem_analyze(args),
        "ctf_pcap_filter_guide": lambda: _handle_pcap_filter_guide(args),
        "ctf_http_evidence_inspect": lambda: _handle_http_evidence(args),
        "ctf_graphql_schema_inspect": lambda: _handle_graphql_inspect(args),
        "ctf_api_spec_inspect": lambda: _handle_api_spec_inspect(args),
        "ctf_sqlite_analyze": lambda: _handle_sqlite_analyze(args),
        "ctf_git_history_analyze": lambda: _handle_git_history(args),
        "ctf_knowledge_stats": _handle_knowledge_stats,
        "ctf_educational_research": lambda: _handle_educational_research(args),
        "ctf_classify_challenge": lambda: _handle_classify_challenge(args),
        "ctf_lookup_skill": lambda: _handle_lookup_skill(args),
        "ctf_discover_specialists": lambda: _handle_discover_specialists(args),
        "ctf_lookup_repos": lambda: _handle_lookup_repos(args),
        "ctf_parse_tool_output": lambda: _handle_parse_tool_output(args),
        "ctf_graph_query": lambda: _handle_graph_query(args),
        "ctf_graph_context": lambda: _handle_graph_context(args),
        "ctf_ttp_lookup": lambda: _handle_ttp_lookup(args),
        "ctf_contradiction_check": lambda: _handle_contradiction_check(args),
        "ctf_evidence_timeline": lambda: _handle_evidence_timeline(args),
        "ctf_verify_candidate_provenance": lambda: _handle_verify_provenance(args),
        "ctf_benchmark_evaluate": lambda: _handle_benchmark_evaluate(args),
    }
    fn = handlers.get(name)
    if fn is None:
        return {"ok": False, "error": f"unhandled_extended_tool:{name}"}
    return fn()


def network_stats() -> dict[str, Any]:
    by_domain: dict[str, int] = {}
    for _, dom in ALL_TOOL_DOMAINS.items():
        by_domain[dom] = by_domain.get(dom, 0) + 1
    return {
        "total_tools": len(ALL_TOOL_DOMAINS),
        "base_tools": len(BASE_TOOL_DOMAINS),
        "extended_tools": len(EXTENDED_TOOL_DOMAINS),
        "domain_count": len(MCP_DOMAINS),
        "covered_domain_count": len(by_domain),
        "domains_missing": [d for d in MCP_DOMAINS if d not in by_domain],
        "by_domain": by_domain,
    }
