#!/usr/bin/env python3
"""
Tests for Subagent A3 deliverables:
  1. 1,050 deduplicated GitHub repo intelligence records + 4-tier integration status
  2. 315 unique tools across 5 packs (63 per pack; 13 baseline parsers preserved)
  3. 56 consolidated MCP capabilities across all 33 Section-7 domains + coordinator least privilege
  4. 25,000+ curated FTS5 knowledge records across dual read-only DBs, zero duplicates,
     < 50 ms query latency, < 200 MB RSS, and read-only immutability
  5. UnifiedIntelligenceGraph 13-type reasoning chain, search/filter, traverse, dedup,
     and strict max_tokens prompt-context bounding
  6. Portability audit: zero hardcoded host home path literals in owned files
"""
from __future__ import annotations

import base64
import io
import json
import sqlite3
import struct
import subprocess
import sys
import time
import wave
import zipfile
import zlib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import mcp_ctf_server
from intelligence.github_repo_intelligence import (
    GITHUB_REPOS,
    INTEGRATION_STATUSES,
    REPO_BY_ID,
    REPO_DOMAINS,
    get_repo,
    list_repos,
    repo_stats,
    search_repos,
)
from intelligence.knowledge_retrieval import CTFKnowledgeRetriever
from intelligence.mcp_coordinator import ALL_CTF_MCP_TOOLS, MCPCoordinator
from intelligence.mcp_network import ALL_TOOL_DOMAINS, MCP_DOMAINS, network_stats
from intelligence.tool_intelligence import (
    EXTENDED_PARSERS,
    SUPPORTED_PARSERS,
    TOOL_PACKS,
    list_tools,
    parse_tool_output,
    tool_stats,
)
from intelligence.unified_intelligence_graph import CHAIN_NODE_TYPES, UnifiedIntelligenceGraph


def test_github_repo_intelligence_1050_dedup_and_statuses() -> None:
    st = repo_stats(detect_installed=True)
    assert st["total_repos"] == 1050
    assert st["unique_ids"] == 1050
    assert st["unique_names"] == 1050
    assert st["unique_urls"] == 1050
    assert st["deduplicated_duplicates_dropped"] == 0
    assert st["domain_count"] == 15
    assert set(st["by_domain"].keys()) == set(REPO_DOMAINS)
    assert all(cnt == 70 for cnt in st["by_domain"].values())

    # Four mutually exclusive integration statuses sum exactly to 1,050
    assert set(st["by_status"].keys()) == set(INTEGRATION_STATUSES)
    status_sum = (
        st["indexed_count"]
        + st["installed_count"]
        + st["integrated_count"]
        + st["independently_tested_count"]
    )
    assert status_sum == 1050
    assert st["auto_clone_enabled"] is False
    assert st["canonical_upstream_count"] > 0 and st["ecosystem_index_count"] > 0

    # Zero fabricated star/commit metrics
    for rec in GITHUB_REPOS:
        assert "stars" not in rec and "star_count" not in rec
        assert rec["never_auto_clone"] is True
        assert rec["official_url"].startswith("https://github.com/")

    assert get_repo("Gallopsled/pwntools") is not None
    assert get_repo("GH-0001") is not None
    assert get_repo("https://github.com/RsaCtfTool/RsaCtfTool.git") is not None
    assert len(list_repos(domain="cryptography")) == 70
    hits = search_repos("volatility memory", domain="digital_forensics", limit=5)
    assert hits and any("volatility" in h["repo_name"].lower() for h in hits)
    assert len(REPO_BY_ID) == 1050


def test_tool_intelligence_315_unique_across_5_packs() -> None:
    st = tool_stats()
    assert st["total_tools"] == 315
    assert st["unique_ids"] == 315
    assert st["unique_names"] == 315
    assert set(TOOL_PACKS.keys()) == {"core", "crypto-math", "re-pwn", "forensics-stego", "network-web"}
    assert all(st["by_pack"][p] == 63 for p in TOOL_PACKS)

    # Exact 13 baseline parsers preserved untouched
    expected_13 = {
        "file", "strings", "exiftool", "binwalk", "readelf", "objdump",
        "checksec", "tshark", "sqlite3", "yara", "openssl", "zsteg", "fls",
    }
    assert set(SUPPORTED_PARSERS) == expected_13
    assert len(EXTENDED_PARSERS) >= 4
    assert parse_tool_output("capinfos", "File name: test.pcap\nNumber of packets: 12\n")["parsed"] is True
    assert len(list_tools(tool_pack="crypto-math")) == 63


def test_mcp_56_tools_33_domains_handlers_and_coordinator(tmp_path: Path) -> None:
    ns = network_stats()
    assert ns["total_tools"] == 56
    assert ns["base_tools"] == 15
    assert ns["extended_tools"] == 41
    assert ns["domain_count"] == 33
    assert ns["covered_domain_count"] == 33
    assert ns["domains_missing"] == []

    schema_names = [t["name"] for t in mcp_ctf_server.TOOLS_SCHEMA]
    assert len(schema_names) == 56 == len(set(schema_names))
    assert set(schema_names) == set(ALL_CTF_MCP_TOOLS) == set(ALL_TOOL_DOMAINS.keys())

    list_rpc = mcp_ctf_server.handle_rpc({"jsonrpc": "2.0", "id": 99, "method": "tools/list"})
    assert len(list_rpc["result"]["tools"]) == 56

    # Coordinator least-privilege checks
    coord = MCPCoordinator()
    assert coord.get_allowed_mcp_tools("UNKNOWN-AGENT") == ["ctf_status", "ctf_protocol_reference", "ctf_query_knowledge"]
    assert "ctf_independent_verify" not in coord.get_allowed_mcp_tools("CTF-00")
    assert "ctf_independent_verify" in coord.get_allowed_mcp_tools("CTF-11")
    assert "ctf_independent_verify" in coord.get_allowed_mcp_tools("CTF-12")
    assert "ctf_independent_verify" in coord.get_allowed_mcp_tools("VER-AGT-01")
    edu = coord.get_allowed_mcp_tools("EDU-TUTOR")
    for forbidden in ("ctf_binary_analyze", "ctf_validate_flag", "ctf_independent_verify", "ctf_solve_challenge"):
        assert forbidden not in edu

    # Build tiny synthetic fixtures for safe read-only handlers
    zip_p = tmp_path / "sample.zip"
    with zipfile.ZipFile(zip_p, "w") as zf:
        zf.writestr("../escape.txt", "note")
        zf.writestr("readme.txt", "hello")

    # Minimal valid PNG with valid CRC
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", zlib.crc32(ctype + data) & 0xFFFFFFFF)

    png_p = tmp_path / "tiny.png"
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    png_p.write_bytes(b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr) + _chunk(b"IDAT", zlib.compress(b"\x00\x00\x00\x00")) + _chunk(b"IEND", b"") + b"TAIL")

    wav_buf = io.BytesIO()
    with wave.open(wav_buf, "wb") as wf:
        wf.setnchannels(1)
        wf.setsampwidth(2)
        wf.setframerate(8000)
        wf.writeframes(b"\x00\x01" * 100)
    wav_p = tmp_path / "tiny.wav"
    wav_p.write_bytes(wav_buf.getvalue())

    db_p = tmp_path / "sample.db"
    conn = sqlite3.connect(str(db_p))
    conn.execute("CREATE TABLE notes (id INT, body TEXT)")
    conn.execute("INSERT INTO notes VALUES (1, 'ok')")
    conn.commit()
    conn.close()

    elf_p = tmp_path / "fake.elf"
    elf_p.write_bytes(b"\x7fELF\x02\x01\x01" + b"\x00" * 9 + struct.pack("<HH", 3, 62) + b"\x00" * 32)

    assert mcp_ctf_server.handle_tool_call("ctf_math_reasoning", {"operation": "crt", "remainders": ["2", "3", "2"], "moduli": ["3", "5", "7"]})["solution"] == "23"
    assert mcp_ctf_server.handle_tool_call("ctf_symbolic_compute", {"expression": "2**10 + 5", "operation": "eval"})["result"] == "1029"
    assert mcp_ctf_server.handle_tool_call("ctf_symbolic_compute", {"expression": "__import__('os').system('id')", "operation": "simplify"})["ok"] is False
    assert mcp_ctf_server.handle_tool_call("ctf_constraint_solve", {"a": "3", "b": "1", "m": "11"})["solutions_preview"] == ["4"]
    assert "base64" in mcp_ctf_server.handle_tool_call("ctf_encoding_detect", {"text": base64.b64encode(b"hello world").decode()})["candidates"]
    assert mcp_ctf_server.handle_tool_call("ctf_hash_identify", {"digest": "a" * 64})["candidates"]
    assert mcp_ctf_server.handle_tool_call("ctf_cipher_analyze", {"ciphertext": "HELLO WORLD HELLO"})["ok"] is True
    assert mcp_ctf_server.handle_tool_call("ctf_file_identify", {"artifact_path": str(png_p)})["matches"]
    assert mcp_ctf_server.handle_tool_call("ctf_entropy_profile", {"artifact_path": str(png_p)})["ok"] is True
    arch = mcp_ctf_server.handle_tool_call("ctf_archive_inspect", {"artifact_path": str(zip_p)})
    assert arch["ok"] is True and any("path_traversal" in w for w in arch["warnings"])
    assert mcp_ctf_server.handle_tool_call("ctf_binary_metadata", {"artifact_path": str(elf_p)})["class"] == "ELF64"
    assert mcp_ctf_server.handle_tool_call("ctf_disassembly_interpret", {"disasm_text": "001 <main>:\n  xor eax, eax\n  call 0x2 <puts@plt>"})["xor_instruction_count"] == 1
    assert "SIGSEGV" in mcp_ctf_server.handle_tool_call("ctf_debugger_evidence_interpret", {"trace_text": "SIGSEGV\nrip 0x41414141\n#0 0x41414141"})["signals"]
    audit = mcp_ctf_server.handle_tool_call("ctf_source_code_audit", {"code": "x = eval(user_in)\nkey = 'sk-unit_demo_0000'"})
    assert audit["finding_count"] >= 2 and "sk-unit_demo_0000" not in json.dumps(audit)
    assert mcp_ctf_server.handle_tool_call("ctf_image_analyze", {"artifact_path": str(png_p)})["eof_overlay_bytes"] == 4
    assert mcp_ctf_server.handle_tool_call("ctf_audio_analyze", {"artifact_path": str(wav_p)})["format"] == "wav"
    assert mcp_ctf_server.handle_tool_call("ctf_sqlite_analyze", {"db_path": str(db_p)})["mode"] == "ro"
    http_res = mcp_ctf_server.handle_tool_call("ctf_http_evidence_inspect", {"raw_http": "GET / HTTP/1.1\nAuthorization: Bearer secret_token_1234567890\n"})
    assert "secret_token_1234567890" not in json.dumps(http_res)
    assert mcp_ctf_server.handle_tool_call("ctf_graphql_schema_inspect", {"schema_json": {"__schema": {"types": [{"name": "Mutation", "fields": [{"name": "resetPassword"}]}]}}})["mutation_count"] == 1
    assert mcp_ctf_server.handle_tool_call("ctf_api_spec_inspect", {"spec": {"paths": {"/users/{id}": {"get": {}}}}})["object_id_routes"] == ["/users/{id}"]
    assert mcp_ctf_server.handle_tool_call("ctf_git_history_analyze", {"log_text": "commit abcdef1\n+tok=ghp_1234567890123456789012345"})["secret_pattern_hits_redacted"] == 1
    assert mcp_ctf_server.handle_tool_call("ctf_pcap_filter_guide", {"intent": "dns_exfil"})["display_filter"]
    assert mcp_ctf_server.handle_tool_call("ctf_knowledge_stats", {})["mcp_tools_total"] == 56
    assert mcp_ctf_server.handle_tool_call("ctf_educational_research", {"topic": "jwt", "level": 2})["spoiler_free"] is True
    assert mcp_ctf_server.handle_tool_call("ctf_classify_challenge", {"title": "RSA Cube", "description": "e=3 modulus n"})["ok"] is True
    assert mcp_ctf_server.handle_tool_call("ctf_lookup_repos", {"stats_only": True})["stats"]["total_repos"] == 1050
    assert mcp_ctf_server.handle_tool_call("ctf_graph_query", {"action": "stats"})["stats"]["node_count"] > 1000
    ctx = mcp_ctf_server.handle_tool_call("ctf_graph_context", {"challenge_id": "C1", "title": "JWT Check", "max_tokens": 250})
    assert ctx["estimated_tokens"] <= 250
    assert mcp_ctf_server.handle_tool_call("ctf_contradiction_check", {"evidence": [{"topic": "k", "claim": "A"}, {"topic": "k", "claim": "B"}]})["conflict_count"] == 1
    assert mcp_ctf_server.handle_tool_call("ctf_evidence_timeline", {"events": [{"timestamp": "2026-01-02T00:00:00Z", "summary": "b"}, {"timestamp": "2026-01-01T00:00:00Z", "summary": "a"}]})["timeline"][0]["summary"] == "a"
    prov = mcp_ctf_server.handle_tool_call("ctf_verify_candidate_provenance", {"candidate_value": "CTF{example_decoy_123}", "evidence_ids": ["E1"], "source": "a", "discovery_method": "b"})
    assert prov["decoy_indicators"] and "example_decoy_123" not in prov["candidate_masked"]
    assert mcp_ctf_server.handle_tool_call("ctf_benchmark_evaluate", {"predictions": [{"expected": True, "predicted": True}, {"expected": False, "predicted": False}]})["f1"] == 1.0


def test_expanded_kb_25k_dedup_latency_readonly_and_rss() -> None:
    primary_p = ROOT / "knowledge-base" / "strix_kb.db"
    expanded_p = ROOT / "knowledge-base" / "strix_ctf_expanded_kb.db"
    assert primary_p.is_file() and expanded_p.is_file()
    p_before = primary_p.stat()
    e_before = expanded_p.stat()

    # Check expanded DB size & zero duplicates strictly read-only
    assert expanded_p.stat().st_size < 45 * 1024 * 1024
    conn = sqlite3.connect(f"file:{expanded_p.resolve()}?mode=ro", uri=True)
    total_e = conn.execute("SELECT count(*) FROM docs").fetchone()[0]
    uniq_k = conn.execute("SELECT count(DISTINCT doc_key) FROM docs").fetchone()[0]
    uniq_t = conn.execute("SELECT count(DISTINCT title) FROM docs").fetchone()[0]
    uniq_h = conn.execute("SELECT count(DISTINCT content_sha256) FROM docs").fetchone()[0]
    conn.close()
    assert total_e >= 17_600
    assert total_e == uniq_k == uniq_t == uniq_h

    ret = CTFKnowledgeRetriever(kb_db_path=primary_p, expanded_kb_db_path=expanded_p)
    ks = ret.knowledge_stats()
    assert ks["all_readonly_mode"] is True
    assert ks["primary_kb_docs"] >= 9000
    assert ks["expanded_kb_docs"] >= 17_600
    assert ks["total_curated_knowledge_records"] >= 25_000

    # FTS5 query latency check (< 50 ms)
    t0 = time.perf_counter()
    hits = ret.query_all_kb_readonly("jwt algorithm confusion tls sni", limit=10)
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert hits and elapsed_ms < 50.0, f"FTS5 query took {elapsed_ms:.2f} ms"

    exp_only = ret.search("png ihdr crc", kind="expanded_kb_doc", limit=5)
    assert exp_only and all(r["source"] == "strix_ctf_expanded_kb.db" for r in exp_only)

    ret.close()

    # Verify neither DB was mutated
    assert primary_p.stat().st_size == p_before.st_size
    assert primary_p.stat().st_mtime_ns == p_before.st_mtime_ns
    assert expanded_p.stat().st_size == e_before.st_size
    assert expanded_p.stat().st_mtime_ns == e_before.st_mtime_ns

    # Clean isolated subprocess RSS check (< 200 MB VmRSS / VmHWM)
    probe_code = (
        "from intelligence.knowledge_retrieval import CTFKnowledgeRetriever; "
        "from intelligence.unified_intelligence_graph import UnifiedIntelligenceGraph; "
        "r = CTFKnowledgeRetriever(); r.knowledge_stats(); r.query_all_kb_readonly('jwt tls', limit=10); "
        "g = UnifiedIntelligenceGraph(); g.graph_stats(); "
        "rss = int([l.split()[1] for l in open('/proc/self/status') if l.startswith('VmRSS:')][0]) / 1024.0; "
        "print(f'{rss:.1f}')"
    )
    rss_out = subprocess.check_output([sys.executable, "-c", probe_code], cwd=str(ROOT), text=True).strip()
    rss_mb = float(rss_out)
    assert rss_mb < 200.0, f"Process VmRSS too high: {rss_mb:.1f} MB"


def test_unified_intelligence_graph_chain_search_dedup_and_budget() -> None:
    g = UnifiedIntelligenceGraph()
    st = g.graph_stats()
    assert st["node_count"] >= 1000
    assert st["edge_count"] >= 1000
    assert st["kb_backed_docs"] >= 25_000
    assert set(st["full_chain_types"]) == set(CHAIN_NODE_TYPES)

    sg = g.build_challenge_subgraph(
        "CHAL-GRAPH-1",
        title="Broken JWT & GraphQL",
        description="API endpoint exposes GraphQL introspection and weak HS256 JWT token",
        observations=["Observed alg=HS256 header"],
    )
    assert sg["complete_chain"] is True
    assert set(CHAIN_NODE_TYPES).issubset(set(sg["node_types_present"]))

    hits = g.search("jwt", node_type="KnowledgeRecord", limit=5)
    assert hits and all(h["node_type"] == "KnowledgeRecord" for h in hits)

    trav = g.traverse("cat:cryptography", max_depth=2, max_nodes=25)
    assert trav["root"] == "cat:cryptography" and len(trav["nodes"]) >= 2

    dedup = g.detect_duplicate_records()
    assert dedup["duplicate_group_count"] == 0

    ctx = g.build_compact_prompt_context(
        "CHAL-GRAPH-1",
        title="Broken JWT",
        description="Check RFC 7519 alg pinning and JWKS",
        max_tokens=180,
    )
    assert ctx["estimated_tokens"] <= 180
    assert ctx["complete_chain"] is True


def test_portability_no_hardcoded_host_paths_in_a3_files() -> None:
    needle = "/home/" + "kali"
    owned = [
        ROOT / "intelligence" / "github_repo_intelligence.py",
        ROOT / "intelligence" / "tool_intelligence.py",
        ROOT / "intelligence" / "mcp_network.py",
        ROOT / "intelligence" / "mcp_coordinator.py",
        ROOT / "mcp_ctf_server.py",
        ROOT / "scripts" / "build_expanded_intelligence_db.py",
        ROOT / "intelligence" / "unified_intelligence_graph.py",
        ROOT / "intelligence" / "knowledge_retrieval.py",
        ROOT / "tests" / "test_ctf_verification_memory_mcp.py",
        ROOT / "tests" / "test_ctf_repos_mcp_graph_25k.py",
    ]
    for fp in owned:
        txt = fp.read_text(encoding="utf-8")
        assert needle not in txt, f"Hardcoded host path found in {fp.name}"
