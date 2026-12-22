#!/usr/bin/env python3
"""
Tests for Subagent C intelligence catalogs, classification engine, protocol/format
references, hybrid BM25+TF-IDF retrieval (with read-only strix_kb.db), tool
intelligence, structured output parsers, and sanitized CTFToolSelector.
"""
from __future__ import annotations

import os
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ctf.memory_store import CTFMemoryStore
from ctf.tool_selector import CTF_PYTHON_LIBS, CTF_TOOL_CATALOG, CTFToolSelector
from intelligence.classification_engine import (
    CLASSIFICATION_PATTERNS,
    PATTERN_BY_ID,
    ChallengeClassificationEngine,
    pattern_stats,
)
from intelligence.knowledge_retrieval import CTFKnowledgeRetriever
from intelligence.methodology_engine import (
    METHODOLOGY_BY_ID,
    METHODOLOGY_CATALOG,
    PLAYBOOK_BY_ID,
    PLAYBOOKS,
    engine_stats,
    get_playbook,
    list_playbooks,
    select_methodologies,
)
from intelligence.protocol_format_refs import (
    PROTOCOL_FORMAT_REFS,
    REF_BY_ID,
    list_refs,
    lookup_ref,
    ref_stats,
)
from intelligence.semantic_search import HybridSearchIndex, SearchDocument
from intelligence.skills_catalog import (
    SKILL_BY_ID,
    SKILLS_CATALOG,
    SPECIALIZATIONS,
    catalog_stats,
    get_skill,
    list_skills,
    recommend_skills_for_clues,
)
from intelligence.tool_intelligence import (
    SUPPORTED_PARSERS,
    TOOL_BY_ID,
    TOOL_BY_NAME,
    TOOL_INTELLIGENCE_CATALOG,
    TOOL_PACKS,
    discover_safe_host_tools,
    get_tool_info,
    list_tools,
    parse_tool_output,
    tool_stats,
)


def test_skills_catalog_volume_uniqueness_and_apis() -> None:
    stats = catalog_stats()
    assert stats["total_skills"] >= 624
    assert stats["total_skills"] == stats["unique_ids"] == stats["unique_titles"] == stats["unique_procedures"]
    assert set(stats["by_category"].keys()) == set(SPECIALIZATIONS)
    assert len(SPECIALIZATIONS) == 15
    assert all(cnt >= 40 for cnt in stats["by_category"].values())

    s0 = get_skill("SKL-0001")
    assert s0 is not None
    assert s0["skill_id"] == "SKL-0001"
    for field in (
        "title", "category", "subtopic", "difficulty", "trigger_indicators",
        "applicable_tools", "technical_procedure", "common_mistakes",
        "verification_check", "defensive_takeaway", "educational_sources",
    ):
        assert s0[field], f"Missing {field}"

    crypto_skills = list_skills(category="cryptography", difficulty="Beginner")
    assert len(crypto_skills) >= 5
    recs = recommend_skills_for_clues("png ihdr crc lsb zsteg", category="steganography", limit=5)
    assert recs and any("PNG" in r["title"] or "LSB" in r["title"] for r in recs)


def test_methodology_engine_and_playbooks() -> None:
    stats = engine_stats()
    assert stats["total_methodologies"] >= 216
    assert stats["total_methodologies"] == stats["unique_methodology_ids"] == stats["unique_methodology_titles"]
    assert stats["total_playbooks"] >= 28
    assert stats["total_playbooks"] == stats["unique_playbook_ids"]

    for m in METHODOLOGY_CATALOG:
        assert m["investigation_steps"]
        assert m["progressive_hints"]
        assert m["verification_criteria"]
        assert all(sid in SKILL_BY_ID for sid in m["skill_ids"])

    for pb in PLAYBOOKS:
        assert pb["phases"]
        assert all(mid in METHODOLOGY_BY_ID for mid in pb["methodology_ids"])
        assert all(sid in SKILL_BY_ID for sid in pb["skill_ids"])

    selected = select_methodologies(category="network_analysis", clues="pcapng dns tunnel txt", limit=4)
    assert selected and all(m["category"] == "network_forensics" for m in selected)

    jwt_pb = get_playbook("jwt oauth saml")
    assert jwt_pb is not None and jwt_pb["playbook_id"] == "PB-03"
    assert len(list_playbooks(category="web_exploitation")) >= 4


def test_classification_engine_patterns_and_accuracy() -> None:
    stats = pattern_stats()
    assert stats["total_patterns"] >= 112
    assert stats["total_patterns"] == stats["unique_ids"]

    eng = ChallengeClassificationEngine()

    r_png = eng.classify("Hidden Pixels", "Check LSB and metadata", [{"name": "clue.dat", "magic_hex": "89504e470d0a1a0a"}])
    assert r_png["primary_category"] == "steganography"
    assert r_png["primary_ctf_category"] == "steganography"
    assert r_png["matched_pattern_ids"]

    r_jwt = eng.classify("Token Trouble", "Found eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc and GraphQL __schema")
    assert r_jwt["primary_category"] == "api_security"
    assert r_jwt["recommended_playbook_id"] in PLAYBOOK_BY_ID

    r_pcap = eng.classify("DNS Leak", "Investigate capture.pcapng for TXT record exfil", [{"name": "capture.pcapng", "magic_hex": "0a0d0d0a"}])
    assert r_pcap["primary_category"] == "network_forensics"

    r_rsa = eng.classify("Small Exponent", "Textbook RSA e=3 modulus with pem key")
    assert r_rsa["primary_category"] == "cryptography"

    r_elf = eng.classify("Vault Binary", "Analyze stripped ELF with checksec relro canary", [{"name": "vault", "magic_hex": "7f454c46"}])
    assert r_elf["primary_category"] in ("reverse_engineering", "binary_analysis")

    r_ai = eng.classify("Assistant Guard", "Test indirect prompt injection in RAG vector db and MCP server")
    assert r_ai["primary_category"] == "ai_security"

    r_k8s = eng.classify("Cluster Audit", "Review Kubernetes ClusterRole RBAC and NetworkPolicy yaml")
    assert r_k8s["primary_category"] == "container_security"


def test_protocol_and_format_references() -> None:
    stats = ref_stats()
    assert stats["total_refs"] >= 32
    assert stats["total_refs"] == stats["unique_ids"]

    expected_names = (
        "HTTP/1.1", "HTTP/2", "WebSocket", "JWT", "JWS", "JWK",
        "OAuth", "OpenID Connect", "SAML 2.0", "GraphQL", "CORS",
        "DNS", "TLS 1.2", "TCP", "ICMP", "FTP", "SMTP",
        "PCAP", "PCAPNG", "ELF", "PE", "Mach-O", "WebAssembly",
        ".pyc", ".class", "DEX", "PNG", "JPEG", "WAV", "PDF",
        "ZIP", "GZIP", "TAR", "SQLite 3", "Git", "ASN.1",
    )
    all_names = " | ".join(r["name"] for r in PROTOCOL_FORMAT_REFS)
    for needle in expected_names:
        assert needle in all_names, f"Missing protocol/format ref: {needle}"

    elf = lookup_ref("7f454c46")
    assert elf is not None and "ELF" in elf["name"]
    assert list_refs(kind="auth_standard")


def test_tool_intelligence_catalog_and_packs() -> None:
    stats = tool_stats()
    assert stats["total_tools"] >= 160
    assert stats["total_tools"] == stats["unique_ids"] == stats["unique_names"]
    assert set(TOOL_PACKS.keys()) == {"core", "crypto-math", "re-pwn", "forensics-stego", "network-web"}
    assert set(stats["by_pack"].keys()) == set(TOOL_PACKS.keys())

    # Verify all Master §9 candidates exist
    candidates = [
        "python3", "file", "strings", "xxd", "jq", "rg", "exiftool", "cyberchef",
        "yara", "sage", "sympy", "Crypto", "openssl", "z3", "RsaCtfTool",
        "ghidra", "radare2", "rizin", "cutter", "jadx", "apktool", "capstone",
        "angr", "binaryninja", "gdb", "gef", "pwndbg", "pwn", "checksec",
        "readelf", "objdump", "patchelf", "vol", "autopsy", "sleuthkit", "fls",
        "mmls", "binwalk", "foremost", "bulk_extractor", "pdf-parser", "oletools",
        "sqlite3", "zsteg", "stegsolve", "steghide", "openstego", "audacity",
        "magick", "ffmpeg", "wireshark", "tshark", "scapy", "mitmproxy", "curl",
        "http", "playwright", "har", "openapi",
    ]
    for cand in candidates:
        assert get_tool_info(cand) is not None, f"Missing Master §9 candidate: {cand}"

    for pack_id in TOOL_PACKS:
        assert len(list_tools(tool_pack=pack_id)) >= 25


def test_structured_output_parsers_all_13_tools() -> None:
    expected = {
        "file", "strings", "exiftool", "binwalk", "readelf", "objdump",
        "checksec", "tshark", "sqlite3", "yara", "openssl", "zsteg", "fls",
    }
    assert set(SUPPORTED_PARSERS) == expected

    samples = {
        "file": ("sample.bin: ELF 64-bit LSB executable, x86-64\n", lambda o: o["count"] == 1 and "ELF" in o["format_entries"][0]["description"]),
        "strings": ("hello\nhttps://example.test/api\n/etc/passwd\nflag{sample_test_only}\n", lambda o: len(o["urls"]) == 1 and len(o["flag_candidates"]) == 1),
        "exiftool": ("MIME Type : image/png\nComment : sample note\nAuthor : Alice\n", lambda o: o["tag_count"] == 3 and "Comment" in o["interesting_tags"]),
        "binwalk": ("DECIMAL HEXADECIMAL DESCRIPTION\n0 0x0 PNG image\n1024 0x400 Zip archive data\n", lambda o: o["count"] == 2 and o["signature_hits"][1]["offset_dec"] == 1024),
        "readelf": ("  Class: ELF64\n  Machine: Advanced Micro Devices X86-64\n  [ 1] .text PROGBITS\n  LOAD 0x0 0x0\n", lambda o: o["header"]["Class"] == "ELF64" and ".text" in o["sections"]),
        "objdump": ("0000000000401130 <main>:\n  401130: call 401030 <puts@plt>\n", lambda o: "main" in o["functions"] and "puts@plt" in o["call_targets"]),
        "checksec": ("RELRO: Full RELRO\nStack: Canary found\nNX: NX enabled\nPIE: PIE enabled\n", lambda o: "Full RELRO" in o["mitigations"]["relro"]),
        "tshark": ("eth frames:42 bytes:4096\nhttp frames:5 bytes:1200\n", lambda o: len(o["protocol_hierarchy"]) == 2),
        "sqlite3": ("CREATE TABLE users (id INT, name TEXT);\n1|alice\n", lambda o: "users" in o["tables_detected"]),
        "yara": ("SuspiciousHeader sample.bin\nEmbeddedZip sample.bin\n", lambda o: o["match_count"] == 2),
        "openssl": ("Subject: CN = example.test\nIssuer: CN = Test CA\nDNS:example.test\n", lambda o: "san_dns" in o["fields"] and "subject" in o["fields"]),
        "zsteg": ("b1,rgb,lsb,xy       .. text: \"hello world\"\nb1,r,lsb,xy .. file: PNG image data\n", lambda o: o["count"] == 2),
        "fls": ("r/r 12: readme.txt\nr/r * 15: secret.bak\n", lambda o: o["count"] == 2 and o["deleted_count"] == 1),
    }

    for tool, (sample_out, check) in samples.items():
        res = parse_tool_output(tool, sample_out, "")
        assert res["parsed"] is True
        assert res["tool"] == tool
        assert check(res["observations"]), f"Parser check failed for {tool}: {res}"

    unknown = parse_tool_output("unknown_tool_xyz", "line1\nline2\n", "")
    assert unknown["parsed"] is False and unknown["observations"]["line_count"] == 2


def test_tool_selector_sanitized_no_strix_paths_and_compat() -> None:
    # Check both tool_intelligence discovery and CTFToolSelector discovery
    ti_found = discover_safe_host_tools(probe_versions=False)
    for name, info in ti_found.items():
        p = str(info.get("path") or "")
        assert "/.strix" not in p and "strix-portable" not in p, f"Unsafe path for {name}: {p}"

    # Verify original 24 catalog keys and original 7 python libs preserved
    for orig in ("file", "strings", "xxd", "binwalk", "exiftool", "tshark", "readelf", "objdump", "nm", "radare2", "checksec", "hashid", "steghide", "zsteg", "pngcheck", "foremost", "ghidra", "gdb", "vol", "volatility3", "curl", "amass", "subfinder", "python3"):
        assert orig in CTF_TOOL_CATALOG
    for lib in ("cryptography", "Crypto", "PIL", "z3", "scapy", "requests", "pwn"):
        assert lib in CTF_PYTHON_LIBS

    selector = CTFToolSelector()
    inv = selector.discover_tools(force_refresh=True, probe_versions=True)
    assert inv["summary"]["total_cataloged"] >= 100
    assert inv["summary"]["total_intelligence_catalog"] >= 160
    assert set(inv["packs"].keys()) == set(TOOL_PACKS.keys())
    for name, info in inv["tools"].items():
        p = str(info.get("path") or "")
        assert "/.strix" not in p and "strix-portable" not in p, f"Unsafe CTFToolSelector path for {name}: {p}"
        if info["installed"] and os.path.islink(p):
            tgt = os.readlink(p)
            assert "/.strix" not in tgt and "strix-portable" not in tgt, f"Unsafe symlink target for {name}: {tgt}"

    forensic_tools = selector.select_tools_for_category("digital_forensics")
    assert forensic_tools
    assert selector.get_tool_pack("crypto-math")["pack"]["pack_id"] == "crypto-math"
    assert selector.get_tool_metadata("tshark")["tool_pack"] == "network-web"

    # Run safe tool end-to-end against temp memory store
    with tempfile.TemporaryDirectory() as tmpdir:
        store = CTFMemoryStore(Path(tmpdir))
        res = selector.run_safe_tool(
            tool_name="python3",
            args=["--version"],
            store=store,
            challenge_id="chal-test-01",
        )
        assert res["ok"] is True
        assert "Python" in (res["stdout"] or res["stderr"])
        assert "parsed_observations" in res

        missing = selector.run_safe_tool(
            tool_name="definitely_not_a_real_tool",
            args=[],
            store=store,
            challenge_id="chal-test-01",
        )
        assert missing["ok"] is False and missing["exit_code"] == 127


def test_hybrid_search_lru_and_kb_readonly_retrieval() -> None:
    # Bounded LRU cache unit test
    idx = HybridSearchIndex(max_cache_size=16)
    idx.build([
        SearchDocument("D1", "skill", "cryptography", "RSA small exponent", "cube root unpadded modulus e=3", {}),
        SearchDocument("D2", "skill", "steganography", "PNG LSB plane", "zsteg rgb alpha channel hidden text", {}),
        SearchDocument("D3", "skill", "api_security", "JWT algorithm pinning", "rfc 7519 hs256 rs256 kid jku", {}),
    ])
    hits = idx.search("rsa cube root", limit=2)
    assert hits and hits[0]["doc_id"] == "D1"
    idx.search("rsa cube root", limit=2)
    st = idx.stats()
    assert st["cache_hits"] == 1 and st["cache_misses"] == 1
    for i in range(25):
        idx.search(f"rsa {i}", limit=1)
    assert idx.stats()["cache_size"] <= 16

    # Full unified retriever hitting read-only strix_kb.db
    kb_path = ROOT / "knowledge-base" / "strix_kb.db"
    before_stat = kb_path.stat()
    retriever = CTFKnowledgeRetriever(kb_db_path=kb_path)
    kb_info = retriever.kb_stats()
    assert kb_info["available"] is True
    assert kb_info["mode"] == "ro"
    assert kb_info["doc_count"] >= 9000

    res = retriever.search("jwt algorithm confusion oauth", limit=8, include_kb=True)
    assert len(res) >= 3
    sources = {r["source"] for r in res}
    assert "internal_catalog" in sources
    assert "strix_kb.db" in sources

    kb_only = retriever.search("sql injection", kind="kb_doc", limit=4)
    assert kb_only and all(r["source"] == "strix_kb.db" for r in kb_only)

    # Confirm strix_kb.db was not mutated
    after_stat = kb_path.stat()
    assert after_stat.st_size == before_stat.st_size
    assert after_stat.st_mtime_ns == before_stat.st_mtime_ns

    rec = retriever.recommend_for_challenge(
        title="Broken Token",
        description="API accepts JWT with weak HS256 secret and GraphQL introspection enabled",
    )
    assert rec["classification"]["primary_category"] == "api_security"
    assert rec["skills"] and rec["methodologies"] and rec["playbooks"] and rec["kb_references"]
