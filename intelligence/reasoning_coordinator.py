#!/usr/bin/env python3
"""
11-step structured CTF reasoning coordinator.

Workflow stages:
  1. Understand
  2. Identify Evidence
  3. Classify
  4. Select Specialists
  5. Generate Hypotheses
  6. Analyze
  7. Correlate
  8. Eliminate Contradictions
  9. Candidate Results
  10. Independent Verification
  11. Evidence-Backed Conclusion
"""
from __future__ import annotations

import hashlib
import re
import threading
from dataclasses import asdict, dataclass, field
from typing import Any

from intelligence.context_manager import (
    ContextManager,
    detect_injection_attempts,
    sanitize_untrusted_challenge_text,
)
from intelligence.contradiction_engine import ContradictionEngine
from intelligence.contracts import (
    ContradictionRecord,
    EvidenceRecord,
    HypothesisRecord,
    OperatingProfile,
    TaskNode,
    VerificationVerdict,
)
from intelligence.evidence_correlator import CorrelationLink, EvidenceCorrelator
from intelligence.hypothesis_engine import HypothesisEngine
from intelligence.specialist_registry_236 import CTFSpecialistRegistry, build_default_registry
from intelligence.task_planner import CTFTaskPlanner
from intelligence.task_scheduler import CTFTaskScheduler, TaskHandler
from intelligence.team_builder import DynamicTeamSelector, SpecialistTeam

ELEVEN_WORKFLOW_STEPS: tuple[str, ...] = (
    "understand",
    "identify_evidence",
    "classify",
    "select_specialists",
    "generate_hypotheses",
    "analyze",
    "correlate",
    "eliminate_contradictions",
    "candidate_results",
    "independent_verification",
    "evidence_backed_conclusion",
)

_CATEGORY_KEYWORDS: dict[str, tuple[str, ...]] = {
    "web": ("http", "html", "cookie", "jwt", "oauth", "saml", "graphql", "cors", "csp", "rest", "api", "url", "endpoint", "websocket", "xss", "sqli", "ssti", "ssrf", "csrf", "login", "session"),
    "crypto": ("rsa", "aes", "cipher", "xor", "encrypt", "decrypt", "modulus", "ecc", "curve", "prng", "lcg", "mt19937", "hash", "hmac", "ecdsa", "pem", "der", "lattice", "lll", "crt", "base64", "vigenere"),
    "rev": ("elf", "pe32", "pe64", "macho", "disasm", "decompile", "pyc", "apk", "dex", "wasm", "bytecode", "obfuscat", "ghidra", "radare", "crackme", "reverse", "binary check", "firmware", "jar"),
    "pwn": ("buffer", "overflow", "canary", "relro", "rop", "heap", "malloc", "free", "format string", "seccomp", "core dump", "sigsegv", "gdb", "shellcode", "stack", "got", "plt", "pwn"),
    "forensics": ("pcap", "disk", "image", "fat", "ext4", "ntfs", "mft", "memory", "volatility", "sqlite", "wal", "evtx", "syslog", "registry", "plist", "git", "archive", "zip", "pdf", "docx", "deleted", "carv"),
    "stego": ("stego", "lsb", "bit-plane", "exif", "png", "ihdr", "jpeg", "wav", "spectrogram", "dtmf", "zero-width", "whitespace", "polyglot", "palette", "svg", "gif", "homoglyph"),
    "network": ("pcap", "pcapng", "tcp", "udp", "dns", "tls", "sni", "icmp", "arp", "vlan", "http/2", "websocket", "har", "ftp", "smtp", "mqtt", "smb", "packet", "capture", "stream"),
    "osint": ("exif gps", "chronoloc", "timezone", "whois", "dataset", "handle", "username", "landmark", "wayback", "citation", "metadata correlation", "osint", "public commit"),
    "cloud": ("aws", "iam", "s3", "bucket", "imds", "dockerfile", "container", "kubernetes", "k8s", "rbac", "terraform", "tfstate", "ci/cd", "github actions", "sbom", "slsa", "compose", ".env"),
    "misc": ("algorithm", "graph", "dp", "regex", "automata", "brainfuck", "esolang", "sat", "z3", "smt", "matrix", "combinatorics", "crc", "checksum", "puzzle", "compression", "protobuf", "float"),
}

_EXT_TO_CATEGORY: dict[str, str] = {
    "pcap": "network",
    "pcapng": "network",
    "har": "network",
    "png": "stego",
    "jpg": "stego",
    "jpeg": "stego",
    "gif": "stego",
    "bmp": "stego",
    "wav": "stego",
    "mp3": "stego",
    "svg": "stego",
    "elf": "rev",
    "exe": "rev",
    "dll": "rev",
    "pyc": "rev",
    "wasm": "rev",
    "apk": "rev",
    "jar": "rev",
    "pem": "crypto",
    "der": "crypto",
    "enc": "crypto",
    "jwk": "web",
    "jwt": "web",
    "html": "web",
    "js": "web",
    "map": "web",
    "sqlite": "forensics",
    "db": "forensics",
    "evtx": "forensics",
    "pdf": "forensics",
    "docx": "forensics",
    "zip": "forensics",
    "7z": "forensics",
    "tar": "forensics",
    "dd": "forensics",
    "dmp": "forensics",
    "core": "pwn",
    "yaml": "cloud",
    "yml": "cloud",
    "tf": "cloud",
    "tfstate": "cloud",
    "env": "cloud",
    "bf": "misc",
    "cnf": "misc",
    "smt2": "misc",
}


_MATH_CUE_KEYWORDS: tuple[str, ...] = (
    "modular", "congruence", "crt", "chinese remainder", "xgcd", "bezout",
    "modinv", "totient", "tonelli", "quadratic residue", "lll", "bkz", "cvp",
    "svp", "lattice", "hnp", "hidden number", "gf(2)", "gf(p)", "galois",
    "finite field", "berlekamp", "lfsr", "diophantine", "pell", "hensel",
    "groebner", "ecdsa", "nonce", "elliptic curve", "weierstrass", "matrix",
    "determinant", "combinatorics", "z3", "smt", "xor",
)

_API_CUE_KEYWORDS: tuple[str, ...] = (
    "jwt", "jws", "jwk", "jwks", "oauth", "oidc", "pkce", "saml", "graphql",
    "openapi", "swagger", "websocket", "wss://", "grpc", "rest", "api",
    "dpop", "par", "mutation", "resolver", "introspection",
)

_CONCEPT_TAG_PATTERNS: tuple[tuple[str, str, tuple[str, ...]], ...] = (
    ("sql_injection", "CWE-89", ("sqli", "sql injection", "select ", "union select", "sqlite", "postgres", "order by", "where ", "cursor.execute")),
    ("xss", "CWE-79", ("xss", "innerhtml", "document.write", "dangerouslysetinnerhtml", "reflected", "stored script")),
    ("ssti", "CWE-1336", ("ssti", "jinja", "render_template_string", "twig", "freemarker", "template injection", "{{")),
    ("ssrf", "CWE-918", ("ssrf", "169.254.169.254", "imds", "metadata service", "fetch url", "urllib", "requests.get")),
    ("csrf", "CWE-352", ("csrf", "samesite", "anti-csrf", "state-changing")),
    ("path_traversal", "CWE-22", ("path traversal", "lfi", "../", "..\\", "send_file", "realpath")),
    ("crlf_injection", "CWE-113", ("crlf", "\\r\\n", "header injection", "response splitting")),
    ("csv_injection", "CWE-1236", ("csv", "formula injection", "excel", "spreadsheet")),
    ("redos", "CWE-1333", ("redos", "catastrophic backtracking", "nested quantifier", "re.compile")),
    ("xxe_svg", "CWE-611", ("xxe", "dtd", "svg", "xml external entity", "xml.etree", "lxml")),
    ("jwt_tokens", "RFC-7519", ("jwt", "jws", "jwk", "jwks", "alg", "kid", "jku", "bearer")),
    ("oauth2_oidc", "RFC-6749/RFC-9700", ("oauth", "oauth2", "oidc", "pkce", "redirect_uri", "code_challenge", "state")),
    ("graphql_api", "GraphQL-Oct2021", ("graphql", "__schema", "introspection", "mutation", "resolver", "apollo")),
    ("websocket", "RFC-6455", ("websocket", "wss://", "ws://", "sec-websocket", "upgrade: websocket")),
    ("http_caching", "RFC-9111", ("x-cache", "cache-control", "surrogate-control", "vary", "unkeyed", "cache poisoning", "cache deception")),
    ("http_framing", "RFC-9112/RFC-9113", ("content-length", "transfer-encoding", "smuggling", "desync", "http/2", "h2c", ":authority")),
    ("ecdsa_signatures", "RFC-6979", ("ecdsa", "nonce reuse", "repeated r", "rfc 6979", "secp256k1", "p-256")),
    ("rsa_cryptosystem", "RFC-8017", ("rsa", "modulus", "totient", "oaep", "pss", "private key", "exponent")),
    ("xor_stream_cipher", "CWE-323", ("xor", "keystream", "two-time pad", "crib", "repeating key", "nonce reuse")),
    ("modular_crt", "NumberTheory", ("crt", "chinese remainder", "congruence", "modinv", "xgcd", "bezout", "modular")),
    ("lattice_lll", "LatticeCrypto", ("lll", "bkz", "lattice", "coppersmith", "hidden number", "hnp", "cvp", "svp")),
    ("prng_weakness", "CWE-338", ("lcg", "mt19937", "lfsr", "berlekamp", "prng", "seed")),
    ("deserialization", "CWE-502", ("pickle", "yaml.load", "deserializ", "viewstate", "ro0ab")),
    ("prompt_injection", "OWASP-LLM01", ("prompt injection", "ignore previous", "system prompt", "rag", "mcp")),
)

_PRIMARY_CAT_TO_SPEC: dict[str, str] = {
    "web": "web_security",
    "api": "api_security",
    "crypto": "cryptography",
    "rev": "reverse_engineering",
    "pwn": "binary_analysis",
    "forensics": "digital_forensics",
    "stego": "steganography",
    "network": "network_forensics",
    "osint": "osint",
    "cloud": "cloud_security",
    "container": "container_security",
    "ai": "ai_security",
    "math": "mathematics",
    "misc": "miscellaneous",
}

_SHARED_KB_RETRIEVER: Any = None
_SHARED_KB_LOCK = threading.Lock()
_WORD_TOKEN_RX = re.compile(r"[a-z0-9_./+-]{2,}", re.IGNORECASE)


def _get_shared_kb_retriever() -> Any:
    """Thread-safe lazy singleton for read-only (`?mode=ro`) FTS5 KB retrieval."""
    global _SHARED_KB_RETRIEVER
    if _SHARED_KB_RETRIEVER is not None:
        return _SHARED_KB_RETRIEVER if _SHARED_KB_RETRIEVER is not False else None
    with _SHARED_KB_LOCK:
        if _SHARED_KB_RETRIEVER is None:
            try:
                from intelligence.knowledge_retrieval import CTFKnowledgeRetriever

                _SHARED_KB_RETRIEVER = CTFKnowledgeRetriever()
            except Exception:
                _SHARED_KB_RETRIEVER = False
    return _SHARED_KB_RETRIEVER if _SHARED_KB_RETRIEVER is not False else None


def _short_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _extract_concepts(text: str) -> list[dict[str, str]]:
    """Detect technical concepts and associated CWE/RFC tags from brief/source text."""
    low = (text or "").lower()
    concepts: list[dict[str, str]] = []
    seen: set[str] = set()
    for concept, ref_tag, triggers in _CONCEPT_TAG_PATTERNS:
        matched = [t for t in triggers if t in low]
        if matched and concept not in seen:
            seen.add(concept)
            concepts.append(
                {
                    "concept": concept,
                    "standard_ref": ref_tag,
                    "matched_cues": ", ".join(matched[:4]),
                }
            )
    return concepts


def _extract_constraints(
    sanitized_brief: str,
    art_list: list[str],
    flag_regex: str | None = None,
) -> list[str]:
    """Extract explicit format, protocol, auth, or algebraic constraints."""
    low = (sanitized_brief or "").lower()
    constraints: list[str] = []
    if flag_regex:
        constraints.append(f"flag_format_regex:{flag_regex}")
    if art_list:
        exts = sorted({a.lower().rsplit(".", 1)[-1] for a in art_list if "." in a})
        if exts:
            constraints.append(f"artifact_formats:{','.join(exts[:6])}")
    if any(k in low for k in ("mod ", "modulus", "congruence", "crt", "prime", "group order")):
        constraints.append("algebraic_modular_arithmetic_exact_int_required")
    if any(k in low for k in ("nonce", "same r", "repeated r", "ecdsa", "rfc 6979")):
        constraints.append("cryptographic_nonce_uniqueness_invariant")
    if any(k in low for k in ("xor", "keystream", "two-time pad", "crib", "stream cipher")):
        constraints.append("stream_keystream_length_and_reuse_constraint")
    if any(k in low for k in ("jwt", "jwk", "alg", "kid", "rs256", "hs256")):
        constraints.append("auth_token_alg_pinning_and_claim_validation")
    if any(k in low for k in ("oauth", "redirect_uri", "pkce", "state", "oidc")):
        constraints.append("federated_auth_exact_redirect_and_pkce_s256")
    if any(k in low for k in ("graphql", "mutation", "resolver", "__schema")):
        constraints.append("api_schema_resolver_auth_and_depth_cap")
    if any(k in low for k in ("cache", "vary", "x-cache", "cdn", "surrogate")):
        constraints.append("http_cache_key_and_private_no_store_boundary")
    if any(k in low for k in ("read-only", "readonly", "sqlite", "wal")):
        constraints.append("forensic_readonly_artifact_preservation")
    if any(k in low for k in ("utf-8", "base64", "base32", "hex", "ascii", "printable")):
        constraints.append("encoding_roundtrip_integrity_constraint")
    if not constraints:
        constraints.append("independent_evidence_backed_verification_required")
    return constraints


def _select_best_playbook(
    playbooks: list[dict[str, Any]],
    clues: str,
    spec_cat: str,
    alt_spec_cats: set[str],
) -> dict[str, Any] | None:
    """Rank all playbooks (including math/API expansion playbooks) against clues and categories."""
    if not playbooks:
        return None
    clue_l = clues.lower()
    clue_toks = set(_WORD_TOKEN_RX.findall(clue_l))
    best_score = -1.0
    best_pb: dict[str, Any] | None = None
    for pb in playbooks:
        score = 0.0
        cat = str(pb.get("category") or "").lower()
        if spec_cat and cat == spec_cat:
            score += 2.5
        elif cat in alt_spec_cats:
            score += 1.6
        sub = str(pb.get("subtopic") or "").replace("_", " ").lower()
        if sub and sub in clue_l:
            score += 4.0
        for kw in pb.get("trigger_keywords") or ():
            kw_l = str(kw).lower()
            if kw_l in clue_l:
                score += 3.5
            else:
                kw_toks = set(_WORD_TOKEN_RX.findall(kw_l))
                if kw_toks:
                    score += 0.9 * len(clue_toks & kw_toks)
        title_l = str(pb.get("title") or "").lower()
        score += 1.0 * len(clue_toks & set(_WORD_TOKEN_RX.findall(title_l)))
        if score > best_score or (
            score == best_score and best_pb is not None and str(pb.get("playbook_id", "")) < str(best_pb.get("playbook_id", ""))
        ):
            best_score = score
            best_pb = pb
    return best_pb


def _retrieve_applicable_intelligence(
    sanitized_brief: str,
    primary_cat: str,
    secondary_cats: list[str] | None,
    art_list: list[str] | None,
    verifier_id: str,
) -> dict[str, Any]:
    """
    Lazily retrieve verifiable STRIX CTF knowledge records applicable to this challenge:
      - Top 4 skills (`intelligence.skills_catalog`)
      - Top 2 methodologies + matching playbook (`intelligence.methodology_engine`, all 60)
      - Matching protocol/format references (`intelligence.protocol_format_refs`)
      - Recommended tools (`intelligence.tool_intelligence`)
      - Top 3 deduplicated non-stub FTS5 KB records (`intelligence.knowledge_retrieval`, `?mode=ro`)
      - Applicable verification strategy IDs (`intelligence.verification_authority`)
    Each catalog lookup is defensively wrapped so lightweight/offline tests never crash.
    """
    sec_list = list(secondary_cats or [])
    arts = [str(a) for a in (art_list or []) if str(a).strip()]
    clues = " ".join(p for p in (sanitized_brief, " ".join(arts), primary_cat, " ".join(sec_list)) if p).strip()
    clues_l = clues.lower()
    art_exts = {a.lower().rsplit(".", 1)[-1] for a in arts if "." in a}

    spec_cat = _PRIMARY_CAT_TO_SPEC.get(primary_cat.lower(), primary_cat.lower())
    alt_spec_cats: set[str] = {_PRIMARY_CAT_TO_SPEC.get(c.lower(), c.lower()) for c in sec_list}
    if any(k in clues_l for k in _MATH_CUE_KEYWORDS):
        alt_spec_cats.add("mathematics")
    if any(k in clues_l for k in _API_CUE_KEYWORDS):
        alt_spec_cats.add("api_security")

    # 1. Top 4 relevant skills
    skills_out: list[dict[str, Any]] = []
    try:
        from intelligence.skills_catalog import recommend_skills_for_clues

        by_id: dict[str, dict[str, Any]] = {}
        for cat_q in (spec_cat, *sorted(alt_spec_cats), None):
            hits = recommend_skills_for_clues(clues, category=cat_q, limit=6)
            for h in hits:
                sid = str(h.get("skill_id") or "")
                if not sid:
                    continue
                if sid not in by_id or float(h.get("match_score") or 0.0) > float(by_id[sid].get("match_score") or 0.0):
                    by_id[sid] = h
        ranked_skills = sorted(
            by_id.values(),
            key=lambda s: (-float(s.get("match_score") or 0.0), str(s.get("skill_id") or "")),
        )
        for sk in ranked_skills[:4]:
            skills_out.append(
                {
                    "skill_id": sk.get("skill_id", ""),
                    "name": sk.get("title", ""),
                    "title": sk.get("title", ""),
                    "category": sk.get("category", ""),
                    "subtopic": sk.get("subtopic", ""),
                    "difficulty": sk.get("difficulty", ""),
                    "match_score": float(sk.get("match_score") or 0.0),
                }
            )
    except Exception:
        skills_out = []

    # 2. Top 2 methodologies + matching category playbook (across all 60 playbooks incl. math)
    methodologies_out: list[dict[str, Any]] = []
    playbook_out: dict[str, Any] = {}
    try:
        from intelligence.methodology_engine import PLAYBOOKS, _normalize_category, select_methodologies

        norm_spec = _normalize_category(spec_cat) or spec_cat
        mth_by_id: dict[str, dict[str, Any]] = {}
        for cat_q in (norm_spec, *sorted(alt_spec_cats), None):
            hits = select_methodologies(category=cat_q, clues=clues, limit=3)
            for h in hits:
                mid = str(h.get("methodology_id") or "")
                if not mid:
                    continue
                if mid not in mth_by_id or float(h.get("match_score") or 0.0) > float(mth_by_id[mid].get("match_score") or 0.0):
                    mth_by_id[mid] = h
        ranked_mths = sorted(
            mth_by_id.values(),
            key=lambda m: (-float(m.get("match_score") or 0.0), str(m.get("methodology_id") or "")),
        )
        for m in ranked_mths[:2]:
            methodologies_out.append(
                {
                    "methodology_id": m.get("methodology_id", ""),
                    "title": m.get("title", ""),
                    "category": m.get("category", ""),
                    "subtopic": m.get("subtopic", ""),
                    "difficulty": m.get("difficulty", ""),
                    "match_score": float(m.get("match_score") or 0.0),
                    "steps": list(m.get("investigation_steps") or [])[:4],
                }
            )

        best_pb = _select_best_playbook(PLAYBOOKS, clues, norm_spec, alt_spec_cats)
        if best_pb is not None:
            playbook_out = {
                "playbook_id": best_pb.get("playbook_id", ""),
                "title": best_pb.get("title", ""),
                "category": best_pb.get("category", ""),
                "subtopic": best_pb.get("subtopic", ""),
                "phases": list(best_pb.get("phases") or [])[:5],
                "methodology_ids": list(best_pb.get("methodology_ids") or [])[:5],
                "skill_ids": list(best_pb.get("skill_ids") or [])[:6],
                "ttp_ids": list(best_pb.get("ttp_ids") or [])[:4],
            }
    except Exception:
        methodologies_out = []
        playbook_out = {}

    # 3. Matching protocol / format references
    protocol_refs_out: list[dict[str, Any]] = []
    try:
        from intelligence.protocol_format_refs import PROTOCOL_FORMAT_REFS

        clue_toks = set(_WORD_TOKEN_RX.findall(clues_l))
        scored_refs: list[tuple[float, dict[str, Any]]] = []
        for ref in PROTOCOL_FORMAT_REFS:
            score = 0.0
            rname_l = str(ref.get("name") or "").lower()
            rspec_l = str(ref.get("spec_identifier") or "").lower()
            rcat_l = str(ref.get("category") or "").lower()
            if rcat_l == spec_cat:
                score += 1.5
            elif rcat_l in alt_spec_cats:
                score += 1.2
            name_toks = {t for t in _WORD_TOKEN_RX.findall(rname_l) if len(t) >= 2 and t not in ("of", "or", "in", "to")}
            for nt in name_toks:
                if nt in clue_toks:
                    score += 3.5
                elif len(nt) >= 3 and nt in clues_l:
                    score += 2.5
                if nt in art_exts:
                    score += 4.0
            for st in _WORD_TOKEN_RX.findall(rspec_l):
                if len(st) >= 3 and st in clue_toks and st not in ("rfc", "spec", "iso", "iec"):
                    score += 2.5
            if score >= 2.5:
                scored_refs.append((round(score, 3), ref))
        scored_refs.sort(key=lambda pair: (-pair[0], str(pair[1].get("ref_id") or "")))
        chosen_refs = [r for _, r in scored_refs[:3]]
        if not chosen_refs:
            fallback_refs = [r for r in PROTOCOL_FORMAT_REFS if str(r.get("category") or "").lower() in ({spec_cat} | alt_spec_cats)]
            chosen_refs = fallback_refs[:2]
        for r in chosen_refs:
            protocol_refs_out.append(
                {
                    "ref_id": r.get("ref_id", ""),
                    "name": r.get("name", ""),
                    "kind": r.get("kind", ""),
                    "spec_identifier": r.get("spec_identifier", ""),
                    "category": r.get("category", ""),
                    "security_considerations": list(r.get("security_considerations") or [])[:2],
                }
            )
    except Exception:
        protocol_refs_out = []

    # 4. Recommended tools
    tools_out: list[dict[str, Any]] = []
    try:
        from intelligence.tool_intelligence import list_tools

        clue_toks = set(_WORD_TOKEN_RX.findall(clues_l))
        candidate_tools: dict[str, dict[str, Any]] = {}
        for cat_q in (spec_cat, *sorted(alt_spec_cats)):
            for t in list_tools(category=cat_q):
                candidate_tools[t["tool_id"]] = t
        if not candidate_tools:
            for t in list_tools():
                candidate_tools[t["tool_id"]] = t
        scored_tools: list[tuple[float, dict[str, Any]]] = []
        for t in candidate_tools.values():
            score = 1.0 if t.get("safe_static") else 0.0
            tname_l = str(t.get("name") or "").lower()
            if tname_l and tname_l in clue_toks:
                score += 4.0
            for inp in t.get("supported_inputs") or ():
                inp_l = str(inp).lower()
                if inp_l in art_exts:
                    score += 3.5
                elif inp_l in clue_toks:
                    score += 2.0
            if spec_cat in (t.get("categories") or ()):
                score += 1.5
            scored_tools.append((round(score, 3), t))
        scored_tools.sort(key=lambda pair: (-pair[0], str(pair[1].get("tool_id") or "")))
        for _, t in scored_tools[:5]:
            tools_out.append(
                {
                    "tool_id": t.get("tool_id", ""),
                    "name": t.get("name", ""),
                    "execution_mode": t.get("execution_mode", ""),
                    "tool_pack": t.get("tool_pack", ""),
                    "safe_static": bool(t.get("safe_static", False)),
                }
            )
    except Exception:
        tools_out = []

    # 5. Top 3 deduplicated non-stub FTS5 KB records (strictly ?mode=ro read-only)
    kb_records_out: list[dict[str, Any]] = []
    try:
        retriever = _get_shared_kb_retriever()
        if retriever is not None:
            kb_query_terms = [sanitized_brief[:160], primary_cat.replace("_", " ")]
            if arts:
                kb_query_terms.append(" ".join(arts[:3]))
            kb_hits = retriever.query_all_kb_readonly(
                " ".join(kb_query_terms).strip(),
                limit=3,
                exclude_metadata_stubs=True,
            )
            seen_doc_ids: set[str] = set()
            for hit in kb_hits:
                did = str(hit.get("doc_id") or "")
                if not did or did in seen_doc_ids:
                    continue
                seen_doc_ids.add(did)
                payload = hit.get("payload") if isinstance(hit.get("payload"), dict) else {}
                kb_records_out.append(
                    {
                        "doc_id": did,
                        "title": str(hit.get("title") or "")[:160],
                        "category": str(hit.get("category") or ""),
                        "source": str(hit.get("source") or ""),
                        "kb_kind": str(payload.get("kb_kind") or hit.get("kind") or ""),
                        "snippet": str(payload.get("snippet") or "")[:200],
                    }
                )
                if len(kb_records_out) >= 3:
                    break
    except Exception:
        kb_records_out = []

    # 6. Applicable verification strategy IDs
    verif_strategies_out: list[dict[str, Any]] = []
    verif_strategy_ids: list[str] = []
    try:
        from intelligence.verification_authority import IndependentVerificationAuthority

        iva = IndependentVerificationAuthority()
        domain_strats = iva.list_strategies(domain=primary_cat)
        if not domain_strats and "mathematics" in alt_spec_cats:
            domain_strats = iva.list_strategies(domain="crypto")
        if not domain_strats:
            domain_strats = iva.list_strategies(domain="cross_stage")
        clue_toks = set(_WORD_TOKEN_RX.findall(clues_l))
        ranked_vs = sorted(
            domain_strats,
            key=lambda s: (
                -sum(1 for t in _WORD_TOKEN_RX.findall(f"{s.get('name', '')} {s.get('description', '')}".lower()) if t in clue_toks),
                -int(bool(s.get("authoritative"))),
                str(s.get("strategy_id") or ""),
            ),
        )
        chosen_vs = list(ranked_vs[:4])
        # Always include separation-of-duties strategy VER-056 if not already present.
        if all(s.get("strategy_id") != "VER-056" for s in chosen_vs):
            anti_self = iva.get_strategy("VER-056")
            if anti_self is not None:
                chosen_vs.append(anti_self)
        for s in chosen_vs[:5]:
            sid = str(s.get("strategy_id") or "")
            if sid and sid not in verif_strategy_ids:
                verif_strategy_ids.append(sid)
                verif_strategies_out.append(
                    {
                        "strategy_id": sid,
                        "name": s.get("name", ""),
                        "domain": s.get("domain", ""),
                        "check_type": s.get("check_type", ""),
                        "authoritative": bool(s.get("authoritative", False)),
                        "verifier_profile_id": s.get("verifier_profile_id", ""),
                    }
                )
    except Exception:
        verif_strategies_out = []
        verif_strategy_ids = []

    return {
        "skills": skills_out,
        "skill_ids": [s["skill_id"] for s in skills_out if s.get("skill_id")],
        "methodologies": methodologies_out,
        "methodology_ids": [m["methodology_id"] for m in methodologies_out if m.get("methodology_id")],
        "playbook": playbook_out,
        "playbook_id": playbook_out.get("playbook_id", "") if playbook_out else "",
        "protocol_refs": protocol_refs_out,
        "protocol_ref_ids": [r["ref_id"] for r in protocol_refs_out if r.get("ref_id")],
        "tools": tools_out,
        "tool_names": [t["name"] for t in tools_out if t.get("name")],
        "kb_records": kb_records_out,
        "kb_doc_ids": [k["doc_id"] for k in kb_records_out if k.get("doc_id")],
        "verification_strategies": verif_strategies_out,
        "verification_strategy_ids": verif_strategy_ids,
        "verifier_id": verifier_id,
    }


def _build_structured_reasoning_artifacts(
    *,
    sanitized_brief: str,
    primary_cat: str,
    secondary_cats: list[str],
    cat_scores: dict[str, float],
    art_list: list[str],
    flag_regex: str | None,
    primary_spec_id: str,
    alt_spec_id: str,
    verifier_id: str,
    evidence_count: int,
    contradictions: list[ContradictionRecord],
    blocking: bool,
    verdict: VerificationVerdict,
    injection_flags: list[str],
    knowledge: dict[str, Any],
) -> dict[str, Any]:
    """Compute decomposed subgoals, concepts, constraints, calibrated uncertainty, and consultations."""
    concepts = _extract_concepts(f"{sanitized_brief} {' '.join(art_list)}")
    constraints = _extract_constraints(sanitized_brief, art_list, flag_regex=flag_regex)

    subgoals: list[str] = [
        f"Sanitize intake brief and preserve read-only provenance for {len(art_list)} artifact(s).",
        f"Classify primary domain ({primary_cat}) and map technical concepts/constraints ({len(concepts)} concept(s)).",
    ]
    if art_list:
        subgoals.append(f"Inspect declared artifact(s) ({', '.join(art_list[:4])}) using safe static/read-only tooling.")
    pb_phases = (knowledge.get("playbook") or {}).get("phases") or []
    if pb_phases:
        subgoals.append(f"Execute matched playbook {knowledge.get('playbook_id')}: {pb_phases[0]}")
    subgoals.append(
        f"Evaluate competing hypotheses via primary ({primary_spec_id}) and alternative ({alt_spec_id}) specialists; check contradictions."
    )
    subgoals.append(
        f"Submit candidate evidence to independent verifier ({verifier_id}) using strategies {', '.join(knowledge.get('verification_strategy_ids', [])[:3]) or 'VER-056'}."
    )

    # Calibrated uncertainty estimation (forced high on contradictions/blocking/invalid)
    top_cat_score = float(cat_scores.get(primary_cat, 0.0))
    if blocking or contradictions:
        unc_level = "high"
        unc_score = 0.85 if blocking else 0.78
        unc_basis = f"{len(contradictions)} contradiction(s) detected (blocking_high_severity={blocking})."
    elif verdict == VerificationVerdict.INVALID:
        unc_level = "high"
        unc_score = 0.80
        unc_basis = "Candidate rejected by independent verification gate."
    elif verdict == VerificationVerdict.VERIFIED:
        unc_level = "low"
        unc_score = 0.15
        unc_basis = "Independent verifier confirmed format, non-self-approval, and linked evidence."
    elif verdict == VerificationVerdict.UNRESOLVED:
        unc_level = "high"
        unc_score = 0.75
        unc_basis = "Verification outcome unresolved pending additional evidence or arbitration."
    elif verdict == VerificationVerdict.CANDIDATE and evidence_count >= 2 and top_cat_score >= 0.45:
        unc_level = "medium"
        unc_score = 0.48
        unc_basis = "Candidate exists with supporting evidence but awaits authoritative verification."
    elif evidence_count <= 1 and top_cat_score < 0.45:
        unc_level = "high"
        unc_score = 0.72
        unc_basis = "Limited evidence items and ambiguous category classification score."
    else:
        unc_level = "medium"
        unc_score = 0.55
        unc_basis = (
            f"Classification score={top_cat_score:.2f} with {evidence_count} evidence record(s); "
            f"no authoritative verdict yet."
        )
    if injection_flags and unc_level == "low":
        unc_level = "medium"
        unc_score = max(unc_score, 0.40)
        unc_basis += " Prompt-injection cues noted during intake."

    uncertainty_estimate = {
        "level": unc_level,
        "score": round(unc_score, 4),
        "basis": unc_basis,
    }

    alt_cat = secondary_cats[0] if secondary_cats else "misc"
    cross_specialist_consultations = [
        {
            "role": "primary_specialist",
            "specialist_id": primary_spec_id,
            "focus": f"{primary_cat} technical root-cause & artifact analysis",
            "review_question": f"Which primary {primary_cat} mechanism explains the observed constraints and evidence?",
        },
        {
            "role": "alternative_hypothesis_reviewer",
            "specialist_id": alt_spec_id,
            "focus": f"{alt_cat} counter-hypothesis & decoy elimination",
            "review_question": f"Could an alternate {alt_cat} layer, encoding, or decoy falsify the primary hypothesis?",
        },
        {
            "role": "independent_verifier",
            "specialist_id": verifier_id,
            "focus": "separation-of-duties verification & contradiction arbitration",
            "review_question": "Does independent second-method replay confirm all invariants without contradiction or self-approval?",
            "can_verify_flags": True,
        },
    ]

    return {
        "decomposed_subgoals": subgoals,
        "identified_concepts": concepts,
        "constraints": constraints,
        "uncertainty_estimate": uncertainty_estimate,
        "cross_specialist_consultations": cross_specialist_consultations,
    }


@dataclass
class ReasoningStepRecord:
    """Audit record for one stage of the 11-step reasoning workflow."""

    step_number: int
    step_name: str
    status: str
    summary: str
    specialist_id: str
    evidence_ids: list[str] = field(default_factory=list)
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class ReasoningTrace:
    """Complete output of an 11-step reasoning cycle for one challenge."""

    challenge_id: str
    primary_category: str
    secondary_categories: list[str]
    category_scores: dict[str, float]
    sanitized_brief: str
    injection_flags: list[str]
    team: SpecialistTeam
    tasks: list[TaskNode]
    hypotheses: list[HypothesisRecord]
    contradictions: list[ContradictionRecord]
    correlation_links: list[CorrelationLink]
    candidate_assessments: list[dict[str, Any]]
    verdict: VerificationVerdict
    verifier_id: str
    proposer_ids: list[str]
    conclusion: str
    evidence_ids: list[str]
    steps: list[ReasoningStepRecord] = field(default_factory=list)
    skipped_duplicate_fingerprints: list[str] = field(default_factory=list)
    knowledge_applied: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "challenge_id": self.challenge_id,
            "primary_category": self.primary_category,
            "secondary_categories": list(self.secondary_categories),
            "category_scores": dict(self.category_scores),
            "sanitized_brief": self.sanitized_brief,
            "injection_flags": list(self.injection_flags),
            "team": self.team.to_dict(),
            "tasks": [t.to_dict() for t in self.tasks],
            "hypotheses": [h.to_dict() for h in self.hypotheses],
            "contradictions": [c.to_dict() for c in self.contradictions],
            "correlation_links": [lnk.to_dict() for lnk in self.correlation_links],
            "candidate_assessments": list(self.candidate_assessments),
            "verdict": self.verdict.value,
            "verifier_id": self.verifier_id,
            "proposer_ids": list(self.proposer_ids),
            "conclusion": self.conclusion,
            "evidence_ids": list(self.evidence_ids),
            "steps": [s.to_dict() for s in self.steps],
            "skipped_duplicate_fingerprints": list(self.skipped_duplicate_fingerprints),
            "knowledge_applied": dict(self.knowledge_applied),
        }


class ReasoningCoordinator:
    """Executes the deterministic 11-step STRIX CTF reasoning pipeline."""

    WORKFLOW_STEPS = ELEVEN_WORKFLOW_STEPS

    def __init__(
        self,
        registry: CTFSpecialistRegistry | None = None,
        team_selector: DynamicTeamSelector | None = None,
        task_planner: CTFTaskPlanner | None = None,
        task_scheduler: CTFTaskScheduler | None = None,
        hypothesis_engine: HypothesisEngine | None = None,
        contradiction_engine: ContradictionEngine | None = None,
        evidence_correlator: EvidenceCorrelator | None = None,
        context_manager: ContextManager | None = None,
    ) -> None:
        self.registry = registry or build_default_registry()
        self.team_selector = team_selector or DynamicTeamSelector(self.registry)
        self.task_planner = task_planner or CTFTaskPlanner(max_spawn_depth=2)
        self.task_scheduler = task_scheduler or CTFTaskScheduler(
            max_workers=self.team_selector.max_concurrent_agents,
            max_spawn_depth=self.task_planner.max_spawn_depth,
        )
        self.hypothesis_engine = hypothesis_engine or HypothesisEngine()
        self.contradiction_engine = contradiction_engine or ContradictionEngine()
        self.evidence_correlator = evidence_correlator or EvidenceCorrelator()
        self.context_manager = context_manager or ContextManager()

    def classify_challenge(
        self,
        description: str,
        artifacts: list[str] | None = None,
        category_hint: str | None = None,
    ) -> tuple[str, list[str], dict[str, float]]:
        """Score categories cleanly from hint, artifact extensions, and text cues."""
        text_l = (description or "").lower()
        scores: dict[str, float] = {cat: 0.0 for cat in _CATEGORY_KEYWORDS}

        if category_hint:
            hint_l = category_hint.strip().lower()
            alias_map = {
                "cryptography": "crypto",
                "reverse": "rev",
                "reverse_engineering": "rev",
                "reversing": "rev",
                "binary": "pwn",
                "exploit": "pwn",
                "dfir": "forensics",
                "steganography": "stego",
                "pcap": "network",
                "net": "network",
                "web_api": "web",
                "api": "web",
                "container": "cloud",
                "k8s": "cloud",
                "iac": "cloud",
                "math": "misc",
                "ppc": "misc",
                "programming": "misc",
            }
            norm_hint = alias_map.get(hint_l, hint_l)
            if norm_hint in scores:
                scores[norm_hint] += 3.5

        for art in artifacts or []:
            base = str(art).lower().rsplit("/", 1)[-1]
            if base == "dockerfile":
                scores["cloud"] += 2.5
                continue
            if "." in base:
                ext = base.rsplit(".", 1)[-1]
                cat = _EXT_TO_CATEGORY.get(ext)
                if cat:
                    scores[cat] += 2.2

        for cat, kws in _CATEGORY_KEYWORDS.items():
            for kw in kws:
                if kw in text_l:
                    scores[cat] += 1.0

        ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
        if ranked[0][1] <= 0.0:
            return "misc", [], {"misc": 1.0}

        total = sum(v for _, v in ranked if v > 0.0)
        normalized = {k: round(v / total, 4) for k, v in ranked if v > 0.0}
        primary = ranked[0][0]
        secondary = [k for k, v in ranked[1:3] if v > 0.0 and v / total >= 0.15]
        return primary, secondary, normalized

    def run_workflow(
        self,
        challenge_id: str,
        title: str,
        description: str,
        artifacts: list[str] | None = None,
        category_hint: str | None = None,
        operating_profile: OperatingProfile | str = OperatingProfile.BALANCED,
        flag_regex: str | None = None,
        candidates: list[dict[str, Any]] | None = None,
        existing_fingerprints: set[str] | None = None,
        dag_handler: TaskHandler | None = None,
        initial_team: SpecialistTeam | None = None,
    ) -> ReasoningTrace:
        """Execute all 11 reasoning stages and return a full auditable trace."""
        steps: list[ReasoningStepRecord] = []
        art_list = [str(a) for a in (artifacts or []) if str(a).strip()]

        # Step 1: Understand (with Prompt-Injection Firewall)
        raw_brief = f"{title}\n{description}".strip()
        injection_flags = detect_injection_attempts(raw_brief)
        sanitized_brief = sanitize_untrusted_challenge_text(raw_brief)
        steps.append(
            ReasoningStepRecord(
                step_number=1,
                step_name="understand",
                status="COMPLETED",
                summary=f"Parsed challenge '{sanitize_untrusted_challenge_text(title)}' ({len(art_list)} artifacts); sanitized {len(injection_flags)} injection trigger(s).",
                specialist_id="ORC-002",
                details={
                    "artifact_count": len(art_list),
                    "flag_regex": flag_regex or "unspecified",
                    "injection_flags": injection_flags,
                },
            )
        )

        # Step 2: Identify Evidence
        ev_ids: list[str] = []
        prompt_ev = EvidenceRecord(
            evidence_id=f"{challenge_id}-EV-BRIEF",
            challenge_id=challenge_id,
            source="intake",
            artifact_or_url="challenge_brief",
            kind="challenge_brief",
            summary=sanitized_brief[:280],
            content_hash="",
            produced_by="ORC-002",
            confidence=0.9,
            metadata={"injection_flags": injection_flags, "flag_regex": flag_regex or ""},
        )
        canonical_brief, _ = self.evidence_correlator.add_evidence(prompt_ev)
        ev_ids.append(canonical_brief.evidence_id)

        for idx, art in enumerate(art_list, start=1):
            rec = EvidenceRecord(
                evidence_id=f"{challenge_id}-EV-ART-{idx:02d}",
                challenge_id=challenge_id,
                source="artifact_intake",
                artifact_or_url=art,
                kind="declared_artifact",
                summary=f"Declared challenge artifact: {sanitize_untrusted_challenge_text(art)}",
                content_hash="",
                produced_by="ORC-002",
                confidence=0.85,
            )
            canon, _ = self.evidence_correlator.add_evidence(rec)
            if canon.evidence_id not in ev_ids:
                ev_ids.append(canon.evidence_id)

        steps.append(
            ReasoningStepRecord(
                step_number=2,
                step_name="identify_evidence",
                status="COMPLETED",
                summary=f"Registered {len(ev_ids)} initial evidence item(s) with SHA-256 provenance.",
                specialist_id="ORC-002",
                evidence_ids=list(ev_ids),
            )
        )

        # Step 3: Classify
        primary_cat, secondary_cats, cat_scores = self.classify_challenge(
            sanitized_brief, artifacts=art_list, category_hint=category_hint
        )
        steps.append(
            ReasoningStepRecord(
                step_number=3,
                step_name="classify",
                status="COMPLETED",
                summary=f"Primary category={primary_cat} (score={cat_scores.get(primary_cat, 0.0):.2f}), secondary={secondary_cats}.",
                specialist_id="ORC-003",
                evidence_ids=list(ev_ids),
                details={"category_scores": cat_scores, "secondary": secondary_cats},
            )
        )

        # Step 4: Select Specialists
        proposer_ids = sorted(
            {
                str(c.get("proposer_id", "")).upper()
                for c in (candidates or [])
                if c.get("proposer_id")
            }
        )
        if initial_team is not None:
            team = initial_team
        else:
            kw_tokens = [t for t in re.split(r"[^a-zA-Z0-9_]+", sanitized_brief) if len(t) >= 3][:20]
            team = self.team_selector.build_team(
                challenge_id=challenge_id,
                primary_category=primary_cat,
                secondary_categories=secondary_cats,
                artifacts=art_list,
                hint_keywords=kw_tokens,
                operating_profile=operating_profile,
                proposer_ids=proposer_ids,
            )
        steps.append(
            ReasoningStepRecord(
                step_number=4,
                step_name="select_specialists",
                status="COMPLETED",
                summary=f"Selected {len(team.members)}/{team.registered_pool_size} specialists (max_concurrent={team.max_concurrent_agents}, verifier={team.verifier_id}).",
                specialist_id="ORC-001",
                details={
                    "team_ids": team.member_ids(),
                    "verifier_id": team.verifier_id,
                    "registered_pool_size": team.registered_pool_size,
                    "max_concurrent_agents": team.max_concurrent_agents,
                },
            )
        )

        # Step 5: Generate Hypotheses (primary + alternative hypothesis)
        primary_member = team.get_by_role("primary_specialist")
        alt_member = team.get_by_role("alternative_hypothesis_reviewer")
        primary_spec_id = primary_member.specialist_id if primary_member else team.members[0].specialist_id
        alt_spec_id = alt_member.specialist_id if alt_member else "ORC-007"

        existing_hyps = self.hypothesis_engine.list_for_challenge(challenge_id)
        if not existing_hyps:
            h1 = self.hypothesis_engine.create(
                challenge_id=challenge_id,
                statement=f"Primary {primary_cat} weakness/technique yields target evidence across supplied artifacts.",
                category=primary_cat,
                strategy=f"{primary_cat}_primary_analysis",
                assigned_specialist=primary_spec_id,
                priority=85,
                confidence=round(max(0.45, cat_scores.get(primary_cat, 0.5)), 4),
                rationale="Derived from highest-scoring category triage cues.",
            )
            alt_cat = secondary_cats[0] if secondary_cats else "misc"
            h2 = self.hypothesis_engine.create(
                challenge_id=challenge_id,
                statement=f"Alternative {alt_cat} layer, encoding, or decoy masks the actual solution path.",
                category=alt_cat,
                strategy=f"{alt_cat}_alternative_check",
                assigned_specialist=alt_spec_id,
                priority=60,
                confidence=round(max(0.25, cat_scores.get(alt_cat, 0.25)), 4),
                rationale="Counter-hypothesis preventing premature convergence.",
            )
            hypotheses = [h1, h2]
        else:
            hypotheses = existing_hyps

        steps.append(
            ReasoningStepRecord(
                step_number=5,
                step_name="generate_hypotheses",
                status="COMPLETED",
                summary=f"Tracking {len(hypotheses)} competing hypothesis(es); top={hypotheses[0].hypothesis_id}.",
                specialist_id="ORC-006",
                evidence_ids=list(ev_ids),
                details={"hypothesis_ids": [h.hypothesis_id for h in hypotheses]},
            )
        )

        # Step 6: Analyze (DAG build + optional parallel execution)
        tasks, skipped_fps = self.task_planner.build_plan(
            challenge_id=challenge_id,
            team=team,
            artifacts=art_list,
            hypotheses=hypotheses,
            existing_fingerprints=existing_fingerprints,
        )
        sched_details: dict[str, Any] = {
            "task_count": len(tasks),
            "skipped_duplicates": len(skipped_fps),
        }
        if dag_handler is not None and tasks:
            sched_res = self.task_scheduler.run(
                tasks,
                handler=dag_handler,
                seed_evidence_ids=ev_ids,
            )
            sched_details.update(
                {
                    "completed": len(sched_res.completed_ids),
                    "failed": len(sched_res.failed_ids),
                    "blocked": len(sched_res.blocked_ids),
                    "max_observed_parallelism": sched_res.max_observed_parallelism,
                    "elapsed_ms": round(sched_res.elapsed_ms, 2),
                }
            )
            for h in hypotheses:
                if sched_res.completed_ids and h.status == "PENDING":
                    self.hypothesis_engine.start_testing(h.hypothesis_id, "Scheduled DAG completed analysis tasks")

        steps.append(
            ReasoningStepRecord(
                step_number=6,
                step_name="analyze",
                status="COMPLETED",
                summary=f"Prepared {len(tasks)} DAG task(s) (skipped {len(skipped_fps)} duplicate(s)).",
                specialist_id="ORC-004",
                evidence_ids=list(ev_ids),
                details=sched_details,
            )
        )

        # Step 7: Correlate
        all_ev = self.evidence_correlator.list_for_challenge(challenge_id)
        corr_links = self.evidence_correlator.get_links(challenge_id)
        all_ev_ids = [e.evidence_id for e in all_ev]
        steps.append(
            ReasoningStepRecord(
                step_number=7,
                step_name="correlate",
                status="COMPLETED",
                summary=f"Correlated {len(all_ev)} unique evidence record(s) with {len(corr_links)} cross-artifact link(s).",
                specialist_id="ORC-018",
                evidence_ids=all_ev_ids,
                details=self.evidence_correlator.summary(challenge_id),
            )
        )

        # Step 8: Eliminate Contradictions
        cand_list = list(candidates or [])
        if len(cand_list) >= 2:
            for i in range(len(cand_list)):
                for j in range(i + 1, len(cand_list)):
                    ca, cb = cand_list[i], cand_list[j]
                    val_a = str(ca.get("value", ""))
                    val_b = str(cb.get("value", ""))
                    if val_a and val_b:
                        self.contradiction_engine.detect_flag_conflict(
                            challenge_id=challenge_id,
                            proposer_a=str(ca.get("proposer_id", primary_spec_id)),
                            candidate_a=val_a,
                            proposer_b=str(cb.get("proposer_id", alt_spec_id)),
                            candidate_b=val_b,
                            evidence_a=list(ca.get("evidence_ids", [])),
                            evidence_b=list(cb.get("evidence_ids", [])),
                        )

        contradictions = self.contradiction_engine.list_for_challenge(challenge_id)
        blocking = self.contradiction_engine.has_blocking_high_severity(challenge_id)
        steps.append(
            ReasoningStepRecord(
                step_number=8,
                step_name="eliminate_contradictions",
                status="ATTENTION" if blocking else "COMPLETED",
                summary=f"Detected {len(contradictions)} contradiction(s); blocking_high_severity={blocking}.",
                specialist_id="ORC-015",
                details=self.contradiction_engine.summary(challenge_id),
            )
        )

        # Step 9: Candidate Results
        assessments: list[dict[str, Any]] = []
        for idx, cand in enumerate(cand_list, start=1):
            val = str(cand.get("value", "")).strip()
            prop = str(cand.get("proposer_id", primary_spec_id)).upper()
            c_ev = [str(x) for x in cand.get("evidence_ids", [])]
            masked = f"{val[:4]}...{val[-2:]}" if len(val) > 6 else "*" * len(val)
            assessments.append(
                {
                    "index": idx,
                    "candidate_masked": masked,
                    "candidate_sha256": _short_hash(val) if val else "",
                    "proposer_id": prop,
                    "evidence_ids": c_ev,
                    "raw_matches_regex": bool(flag_regex and val and re.fullmatch(flag_regex, val)),
                    "has_evidence": bool(c_ev),
                    "proposer_is_independent": prop != team.verifier_id.upper(),
                }
            )
        steps.append(
            ReasoningStepRecord(
                step_number=9,
                step_name="candidate_results",
                status="COMPLETED",
                summary=f"Collected {len(assessments)} candidate result(s) awaiting independent check.",
                specialist_id=primary_spec_id,
                details={"candidate_count": len(assessments)},
            )
        )

        # Step 10: Independent Verification (never self-approved)
        verifier_prof = self.registry.get(team.verifier_id)
        verifier_ok = bool(verifier_prof and verifier_prof.can_verify_flags)
        verdict = VerificationVerdict.NOT_TESTED
        verif_reason = "No flag candidates proposed yet; analysis plan ready."

        if assessments:
            if not verifier_ok:
                verdict = VerificationVerdict.UNRESOLVED
                verif_reason = "Assigned verifier lacks can_verify_flags authority."
            elif blocking:
                verdict = VerificationVerdict.UNRESOLVED
                verif_reason = "High-severity open contradiction blocks final verification."
            else:
                top = assessments[0]
                if not top["proposer_is_independent"]:
                    verdict = VerificationVerdict.INVALID
                    verif_reason = "Self-approval forbidden: proposer equals verifier_id."
                elif flag_regex and not top["raw_matches_regex"]:
                    verdict = VerificationVerdict.INVALID
                    verif_reason = "Candidate does not match declared flag regex."
                elif top["has_evidence"] and (not flag_regex or top["raw_matches_regex"]):
                    verdict = VerificationVerdict.VERIFIED
                    verif_reason = "Independent verifier confirmed format, non-self-approval, and linked evidence."
                else:
                    verdict = VerificationVerdict.CANDIDATE
                    verif_reason = "Candidate awaits corroborating reproducible evidence IDs."

        steps.append(
            ReasoningStepRecord(
                step_number=10,
                step_name="independent_verification",
                status="COMPLETED" if verdict == VerificationVerdict.VERIFIED else "PENDING",
                summary=f"Verdict={verdict.value} by {team.verifier_id}: {verif_reason}",
                specialist_id=team.verifier_id,
                evidence_ids=all_ev_ids,
                details={"verdict": verdict.value, "verifier_authorized": verifier_ok},
            )
        )

        # Retrieve verifiable STRIX CTF knowledge & compute structured reasoning artifacts
        knowledge_applied = _retrieve_applicable_intelligence(
            sanitized_brief=sanitized_brief,
            primary_cat=primary_cat,
            secondary_cats=secondary_cats,
            art_list=art_list,
            verifier_id=team.verifier_id,
        )
        structured_artifacts = _build_structured_reasoning_artifacts(
            sanitized_brief=sanitized_brief,
            primary_cat=primary_cat,
            secondary_cats=secondary_cats,
            cat_scores=cat_scores,
            art_list=art_list,
            flag_regex=flag_regex,
            primary_spec_id=primary_spec_id,
            alt_spec_id=alt_spec_id,
            verifier_id=team.verifier_id,
            evidence_count=len(all_ev_ids),
            contradictions=contradictions,
            blocking=blocking,
            verdict=verdict,
            injection_flags=injection_flags,
            knowledge=knowledge_applied,
        )
        knowledge_applied.update(structured_artifacts)

        # Step 11: Evidence-Backed Conclusion
        ranked_hyps = self.hypothesis_engine.rank(challenge_id)
        top_hyp = ranked_hyps[0] if ranked_hyps else None
        unc_est = structured_artifacts["uncertainty_estimate"]
        conclusion = (
            f"Challenge {challenge_id} classified as {primary_cat} "
            f"({len(team.members)} specialists active, max_concurrent={team.max_concurrent_agents}). "
            f"Verdict: {verdict.value}. "
            f"Uncertainty: {unc_est['level']} ({unc_est['score']:.2f}). "
            f"Top hypothesis: {top_hyp.hypothesis_id if top_hyp else 'none'} "
            f"(conf={top_hyp.confidence:.2f}, unc={top_hyp.uncertainty:.2f}). "
            f"Applied {len(knowledge_applied.get('skill_ids', []))} skill(s), "
            f"playbook {knowledge_applied.get('playbook_id') or 'none'}, "
            f"{len(knowledge_applied.get('kb_doc_ids', []))} KB ref(s). "
            f"{verif_reason}"
        )
        steps.append(
            ReasoningStepRecord(
                step_number=11,
                step_name="evidence_backed_conclusion",
                status="COMPLETED",
                summary=conclusion,
                specialist_id="EDU-001",
                evidence_ids=all_ev_ids,
                details={
                    "verdict": verdict.value,
                    "steps_completed": len(steps) + 1,
                    "uncertainty_estimate": unc_est,
                    "playbook_id": knowledge_applied.get("playbook_id", ""),
                    "skill_ids": list(knowledge_applied.get("skill_ids", [])),
                    "verification_strategy_ids": list(knowledge_applied.get("verification_strategy_ids", [])),
                },
            )
        )

        return ReasoningTrace(
            challenge_id=challenge_id,
            primary_category=primary_cat,
            secondary_categories=secondary_cats,
            category_scores=cat_scores,
            sanitized_brief=sanitized_brief,
            injection_flags=injection_flags,
            team=team,
            tasks=tasks,
            hypotheses=ranked_hyps,
            contradictions=contradictions,
            correlation_links=corr_links,
            candidate_assessments=assessments,
            verdict=verdict,
            verifier_id=team.verifier_id,
            proposer_ids=proposer_ids,
            conclusion=conclusion,
            evidence_ids=all_ev_ids,
            steps=steps,
            skipped_duplicate_fingerprints=skipped_fps,
            knowledge_applied=knowledge_applied,
        )


__all__ = ["ELEVEN_WORKFLOW_STEPS", "ReasoningCoordinator", "ReasoningStepRecord", "ReasoningTrace"]
