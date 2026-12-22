#!/usr/bin/env python3
"""
Tests for Retrieval Quality Optimization, Independent Verification Hardening,
and the 7-Part Quality/KB/Catalogue/Repo/56-MCP Functional Auditor
(`tests/test_ctf_retrieval_and_qa_audits.py`).
"""
from __future__ import annotations

import math
import time
from pathlib import Path

from intelligence.capability_evaluator import ContinuousCapabilityEvaluator
from intelligence.contracts import VerificationVerdict
from intelligence.flag_validator import compute_flag_sha256
from intelligence.knowledge_retrieval import (
    _CATEGORY_RELATED,
    _PRIMARY_CAT_BOOST,
    _QUERY_SYNONYMS,
    _SIBLING_CAT_BOOST,
    CTFKnowledgeRetriever,
    _apply_stem_diversity_cap,
    _dedup_by_title,
    _dedup_results,
    _is_metadata_only_rule_stub,
    _normalize_body_prefix_key,
    compress_context,
    scrub_snippet_secrets,
)
from intelligence.methodology_engine import METHODOLOGY_BY_ID, PLAYBOOKS
from intelligence.skills_catalog import SPECIALIZATIONS
from intelligence.quality_assurance_auditor import (
    audit_324_specialists,
    audit_all_56_mcp_tools,
    audit_dual_knowledge_base,
    audit_github_repos,
    audit_taxonomy_and_skills,
    audit_verification_authority,
    eval_retrieval_60_queries,
)
from intelligence.verification_authority import (
    VERIFICATION_STRATEGIES,
    IndependentVerificationAuthority,
    is_independent_verifier,
)

ROOT = Path(__file__).resolve().parent.parent
HOST_HOME_MARKER = "/home/" + "kali"


def test_category_expansion_synonyms_and_kb_01_06() -> None:
    assert _PRIMARY_CAT_BOOST > _SIBLING_CAT_BOOST
    assert "api_security" in _CATEGORY_RELATED["web_exploitation"][1]
    assert "reverse_engineering" in _CATEGORY_RELATED["binary_exploitation"][1]
    assert set(("web_security", "api_security")).issubset(set(_CATEGORY_RELATED["network_analysis"][1]))
    assert set(("container_security", "cloud_security")).issubset(set(_CATEGORY_RELATED["linux_system"][1]))
    assert "mathematics" in _CATEGORY_RELATED["programming_algorithmic"][1]

    required_acronyms = {
        "jwt", "sqli", "xss", "ssrf", "lfi", "csrf", "cors", "idor", "xxe", "ssti",
        "pcap", "pcapng", "lsb", "elf", "eof", "rsa", "aes", "xor", "wal", "mft",
        "evtx", "k8s", "iam", "imds", "sbom", "rag", "wasm", "apk", "dex", "pyc",
    }
    assert required_acronyms.issubset(set(_QUERY_SYNONYMS.keys()))

    ret = CTFKnowledgeRetriever()
    try:
        # KB-01 web_exploitation JWT query must surface JWT skill/ref in top-3
        jwt_hits = ret.search("jwt header algorithm verification", category="web_exploitation", limit=5, include_kb=False)
        assert jwt_hits
        top3_titles = " ".join(str(r.get("title") or "").lower() for r in jwt_hits[:3])
        assert "jwt" in top3_titles

        # Acronym expansion (`sqli` -> SQL Injection / parameterized query)
        sqli_hits = ret.search("sqli blind authentication", category="web_exploitation", limit=5, include_kb=False)
        assert sqli_hits and any(
            any(tok in str(r.get("title") or "").lower() for tok in ("sql", "parameterized"))
            for r in sqli_hits[:3]
        )

        # ContinuousCapabilityEvaluator KB-01..06 == 6/6 and SKL-01..06 == 6/6
        ev = ContinuousCapabilityEvaluator(retriever=ret)
        kb_rate, kb_hits, kb_total = ev._eval_kb()
        sk_rate, sk_hits, sk_total = ev._eval_skills()
        assert (kb_hits, kb_total, kb_rate) == (6, 6, 1.0)
        assert (sk_hits, sk_total, sk_rate) == (6, 6, 1.0)
    finally:
        ret.close()


def test_dedup_stem_diversity_scrubbing_and_compression() -> None:
    items = [
        {"doc_id": "A1", "title": "Carving Verification & Hash Deduplication: Variant One", "score": 0.99},
        {"doc_id": "A2", "title": "carving verification & hash deduplication: variant one", "score": 0.98},
        {"doc_id": "A3", "title": "Carving Verification & Hash Deduplication: Variant Two", "score": 0.95},
        {"doc_id": "A4", "title": "Carving Verification & Hash Deduplication: Variant Three", "score": 0.94},
        {"doc_id": "A5", "title": "Carving Verification & Hash Deduplication: Variant Four", "score": 0.93},
        {"doc_id": "B1", "title": "Deleted-File Carving via Magic Bytes", "score": 0.85},
        {"doc_id": "B2", "title": "Header/Footer File Carving Pipeline", "score": 0.82},
        {"doc_id": "B3", "title": "EOF Overlay Extraction Reference", "score": 0.80},
        {"doc_id": "B4", "title": "Archive Member CRC Verification", "score": 0.78},
        {"doc_id": "B5", "title": "SQLite WAL Frame Recovery", "score": 0.75},
        {"doc_id": "B6", "title": "NTFS MFT Record Timeline Audit", "score": 0.72},
        {"doc_id": "B7", "title": "Memory Dump Kernel Banner Check", "score": 0.70},
        {"doc_id": "B8", "title": "EVTX Event Log Parsing Guide", "score": 0.68},
    ]
    deduped = _dedup_by_title(items)
    assert len(deduped) == 12  # exact case-insensitive duplicate removed

    capped = _apply_stem_diversity_cap(deduped, limit=10, top5_cap=1, top10_cap=2)
    stem_pfx = "carving verification & hash deduplication"
    in_top5 = sum(1 for x in capped[:5] if x["title"].lower().startswith(stem_pfx))
    in_top10 = sum(1 for x in capped[:10] if x["title"].lower().startswith(stem_pfx))
    assert in_top5 == 1
    assert in_top10 == 2

    # Secret scrubbing for URI creds, PEM private keys, and API keys (plain synthetic test literals)
    raw = (
        "Connect via postgres://demo_user:unit_placeholder@db.invalid/app "
        "and keys sk-unit_demo_0000 gsk_unitdemo "
        "-----BEGIN RSA PRIVATE KEY-----\nUNIT_TEST_BODY\n-----END RSA PRIVATE KEY-----"
    )
    scrubbed = scrub_snippet_secrets(raw)
    assert "unit_placeholder" not in scrubbed
    assert "demo_user:" not in scrubbed
    assert "[REDACTED]@" in scrubbed
    assert "sk-unit_demo_0000" not in scrubbed
    assert "gsk_unitdemo" not in scrubbed
    assert "UNIT_TEST_BODY" not in scrubbed
    assert "[REDACTED_PRIVATE_KEY]" in scrubbed

    # Context compression respects token bound and scrubs secrets
    sample_hits = [
        {
            "doc_id": f"D-{i}",
            "kind": "kb_doc",
            "category": "web_security",
            "source": "strix_kb.db",
            "title": f"Security Guide {i}",
            "payload": {"snippet": f"Details with https://user:pass{i}@example.local/path " + ("x " * 80)},
        }
        for i in range(12)
    ]
    compressed = compress_context(sample_hits, max_tokens=120)
    assert compressed
    assert "pass0" not in compressed
    assert math.ceil(len(compressed) / 4) <= 120
    assert len(compressed.split()) <= 120


def test_verification_authority_integrity_hardening() -> None:
    assert len(VERIFICATION_STRATEGIES) == 108
    # Separation-of-duties: coordinators ORC-001..007 / ORC-017..024 must NOT pass verifier gate
    assert not is_independent_verifier("ORC-001")
    assert not is_independent_verifier("ORC-024")
    assert is_independent_verifier("ORC-008")
    assert is_independent_verifier("ORC-016")
    now = time.time()
    flag = "flag{unit_test_auth_alpha}"
    flag_sha = compute_flag_sha256(flag)
    good_art = "a" * 64
    bad_art = "b" * 64

    def _cand() -> dict:
        return {
            "value": flag,
            "source": "artifact:test.bin",
            "discovery_method": "static_decode",
            "supporting_evidence": "Extracted from binary rodata offset 0x10",
            "evidence_ids": ["EV-U1"],
        }

    # Stale timestamp rejected
    r_stale = IndependentVerificationAuthority().assess_candidate(
        _cand(), challenge_id="CU-1", proposer_specialist_id="WEB-001",
        expected_flag_sha256=flag_sha, evidence_timestamp_ts=now - 600.0, max_evidence_age_sec=60.0,
    )
    assert r_stale.verdict == VerificationVerdict.INVALID
    assert "evidence_timestamp_stale" in r_stale.checks_failed

    # Fresh timestamp allowed
    r_fresh = IndependentVerificationAuthority().assess_candidate(
        _cand(), challenge_id="CU-2", proposer_specialist_id="WEB-001",
        expected_flag_sha256=flag_sha, evidence_timestamp_ts=now - 5.0, max_evidence_age_sec=60.0,
    )
    assert r_fresh.verdict == VerificationVerdict.VERIFIED
    assert "evidence_freshness" in r_fresh.checks_passed

    # Checksum mismatch rejected
    r_chk_bad = IndependentVerificationAuthority().assess_candidate(
        _cand(), challenge_id="CU-3", proposer_specialist_id="WEB-001",
        expected_flag_sha256=flag_sha, expected_artifact_sha256=good_art, observed_artifact_sha256=bad_art,
    )
    assert r_chk_bad.verdict == VerificationVerdict.INVALID
    assert "artifact_checksum_mismatch" in r_chk_bad.checks_failed

    # Checksum match allowed
    r_chk_ok = IndependentVerificationAuthority().assess_candidate(
        _cand(), challenge_id="CU-4", proposer_specialist_id="WEB-001",
        expected_flag_sha256=flag_sha, expected_artifact_sha256=good_art, observed_artifact_sha256=good_art,
    )
    assert r_chk_ok.verdict == VerificationVerdict.VERIFIED
    assert "artifact_checksum_verified" in r_chk_ok.checks_passed

    # Unresolved contradiction blocks VERIFIED promotion
    r_con = IndependentVerificationAuthority().assess_candidate(
        _cand(), challenge_id="CU-5", proposer_specialist_id="WEB-001",
        expected_flag_sha256=flag_sha, has_unresolved_contradiction=True,
    )
    assert r_con.verdict == VerificationVerdict.UNRESOLVED
    assert "unresolved_contradiction" in r_con.checks_failed

    # Proposer confidence 1.0 NEVER promotes to VERIFIED without oracle
    r_conf = IndependentVerificationAuthority().assess_candidate(
        _cand(), challenge_id="CU-6", proposer_specialist_id="WEB-001",
        proposer_confidence=1.0,
    )
    assert r_conf.verdict == VerificationVerdict.CANDIDATE
    assert "proposer_confidence_ignored_for_verdict" in r_conf.checks_passed

    # Reproducibility check
    r_rep_ok = IndependentVerificationAuthority().assess_candidate(
        _cand(), challenge_id="CU-7", proposer_specialist_id="WEB-001",
        expected_flag_sha256=flag_sha, allow_reproducibility_check=True, reproduced_sha256=flag_sha,
    )
    assert r_rep_ok.verdict == VerificationVerdict.VERIFIED
    assert "reproducibility_verified" in r_rep_ok.checks_passed

    r_rep_bad = IndependentVerificationAuthority().assess_candidate(
        _cand(), challenge_id="CU-8", proposer_specialist_id="WEB-001",
        expected_flag_sha256=flag_sha, allow_reproducibility_check=True, reproduced_sha256=bad_art,
    )
    assert r_rep_bad.verdict == VerificationVerdict.INVALID
    assert "reproducibility_check_failed" in r_rep_bad.checks_failed


def test_body_prefix_dedup_metadata_stubs_and_math_playbooks() -> None:
    prefix_shared = (
        "Modular arithmetic congruence normalization requires verifying pairwise gcd compatibility "
        "before invoking generalized Chinese Remainder reconstruction over composite moduli."
    )
    assert _normalize_body_prefix_key("  HELLO   World\nTest ", length=12) == "hello world "
    dup_items = [
        {"doc_id": "D1", "title": "First Unique Title", "score": 0.40, "payload": {"snippet": prefix_shared + " alpha"}},
        {"doc_id": "D2", "title": "Second Distinct Title", "score": 0.92, "payload": {"snippet": "  " + prefix_shared.upper() + " beta"}},
        {"doc_id": "D3", "title": "first unique title", "score": 0.85, "payload": {"snippet": "completely different body text long enough to stand apart cleanly from siblings"}},
        {"doc_id": "D4", "title": "Short Body One", "score": 0.50, "payload": {"snippet": "short note"}},
        {"doc_id": "D5", "title": "Short Body Two", "score": 0.45, "payload": {"snippet": "short note"}},
    ]
    deduped = _dedup_results(dup_items)
    ids = [r["doc_id"] for r in deduped]
    # D2 wins over D1 by body-prefix dedup (highest score retained); D3 wins over D1 by title too;
    # D4 and D5 stay distinct because their body prefix is shorter than 60 chars.
    assert ids == ["D2", "D3", "D4", "D5"]

    semgrep_stub = {"doc_id": "S1", "title": "Semgrep Rule Example", "score": 10.0, "bm25_score": 10.0, "source": "strix_kb.db", "category": "authentication", "payload": {"kb_kind": "semgrep_rule", "snippet": "rule body"}}
    yaml_stub = {"doc_id": "S2", "title": "Thin Frontmatter Stub", "score": 10.0, "bm25_score": 10.0, "source": "strix_kb.db", "category": "authentication", "payload": {"kb_kind": "trailofbits_reference", "snippet": "---\nname: thin-stub\ndescription: metadata only\n---\n"}}
    rich_doc = {"doc_id": "R1", "title": "Rich Guide Example", "score": 10.0, "bm25_score": 10.0, "source": "strix_kb.db", "category": "authentication", "payload": {"kb_kind": "reference_guide", "snippet": "Detailed defensive engineering walkthrough " * 10}}
    assert _is_metadata_only_rule_stub(semgrep_stub) is True
    assert _is_metadata_only_rule_stub(yaml_stub) is True
    assert _is_metadata_only_rule_stub(rich_doc) is False

    ret = CTFKnowledgeRetriever()
    try:
        ranked = ret._rerank_unified([semgrep_stub, yaml_stub, rich_doc], "example guide", primary_cat=None, sibling_cats=())
        scores = {r["doc_id"]: r["score"] for r in ranked}
        assert ranked[0]["doc_id"] == "R1"
        assert scores["S1"] < scores["R1"]
        assert scores["S2"] < scores["R1"]

        kb_no_stubs = ret.query_all_kb_readonly("secret key jwt rule", limit=10, exclude_metadata_stubs=True)
        assert kb_no_stubs and all(not _is_metadata_only_rule_stub(r) for r in kb_no_stubs)
        ret_no_stubs = ret.retrieve("secret key jwt rule", limit=10, exclude_metadata_stubs=True)
        assert ret_no_stubs and all(not _is_metadata_only_rule_stub(r) for r in ret_no_stubs)
    finally:
        ret.close()

    # PB-57..PB-60 mathematics playbooks cover the previously missing category (15/15 covered, 0 missing)
    assert len(PLAYBOOKS) == 60
    covered_cats = {pb["category"] for pb in PLAYBOOKS}
    assert set(SPECIALIZATIONS) - covered_cats == set()
    math_pbs = [pb for pb in PLAYBOOKS if pb["category"] == "mathematics"]
    assert [pb["playbook_id"] for pb in math_pbs] == ["PB-57", "PB-58", "PB-59", "PB-60"]
    for pb in math_pbs:
        assert pb["methodology_ids"] and all(METHODOLOGY_BY_ID[mid]["category"] == "mathematics" for mid in pb["methodology_ids"])


def test_qa_audits_smoke_and_portability() -> None:
    sp = audit_324_specialists()
    assert sp["passed"] is True
    assert sp["registered_specialists"] == 324
    assert sp["currently_executing"] == 0
    assert sp["selection_benchmark_45"]["total_cases"] == 45
    assert sp["selection_benchmark_45"]["top1_hits"] == 45
    assert sp["selection_benchmark_45"]["top3_hits"] == 45
    assert sp["unseen_holdout_26"]["total_cases"] == 26
    assert sp["unseen_holdout_26"]["divisions_covered"] == 13
    assert sp["unseen_holdout_26"]["top1_hits"] == 26
    assert sp["unseen_holdout_26"]["top3_hits"] == 26

    va = audit_verification_authority()
    assert va["passed"] is True
    assert va["total_verifiers"] == 41
    assert va["total_strategies"] == 108
    assert va["benchmark_36"]["passed"] == 36
    assert va["benchmark_36"]["confusion_metrics"]["FP"] == 0

    kb = audit_dual_knowledge_base()
    assert kb["passed"] is True
    assert kb["total_records"] == 33755
    assert kb["zero_mutations_verified"] is True
    assert kb["total_live_flag_contamination"] == 0
    assert kb["total_host_path_hits"] == 0
    qtd = kb["query_time_dedup_verification"]
    assert qtd["verified"] is True
    assert qtd["duplicate_title_rows_collapsed"] == 168
    assert qtd["remaining_duplicate_titles"] == 0
    assert qtd["near_dup_prefix140_rows_collapsed"] >= 21
    assert qtd["remaining_near_dup_prefix140"] == 0
    assert qtd["pattern_row_classification"]["total_pattern_rows"] == 7
    assert qtd["pattern_row_classification"]["by_kind"] == {
        "anthropic_cybersec_skill": 5,
        "semgrep_rule": 1,
        "trailofbits_reference": 1,
    }
    assert qtd["pattern_row_classification"]["raw_values_emitted"] is False

    rt = eval_retrieval_60_queries()
    assert rt["passed"] is True
    assert rt["kb_01_06_regression"]["optimized_hits"] == 6
    assert rt["modes"]["optimized_hybrid_dual_kb"]["duplicate_titles_in_top5"] == 0

    tx = audit_taxonomy_and_skills()
    assert tx["passed"] is True
    assert tx["skills"]["count"] == 2040
    assert tx["ttps"]["count"] == 1050
    assert tx["techniques"]["count"] == 1050
    assert tx["methodologies"]["count"] == 1020
    assert tx["playbooks"]["count"] == 60
    assert tx["missing_playbook_categories"] == []

    rp = audit_github_repos()
    assert rp["passed"] is True
    assert rp["total_repos"] == 1050
    assert rp["invalid_github_url_count"] == 0
    assert len(rp["unsafe_install_command_hits"]) == 0
    assert rp["four_bucket_sum"] == 1050

    mc = audit_all_56_mcp_tools()
    assert mc["discovery_ok"] is True
    assert mc["tools_listed"] == 56
    assert mc["tools_invoked"] == 56
    assert all(mc["least_privilege_checks"].values())
    assert all(mc["error_handling_checks"].values())
    assert all(mc["prompt_injection_checks"].values())
    assert not mc["determinism_2run"]["failures"]
    # Report honest status: allow only the 2 known unowned MCP server defects until patched upstream.
    unexpected_failures = [
        f["tool"] for f in mc["failed_tools"]
        if f["tool"] not in {"ctf_binary_analyze", "ctf_discover_specialists"}
    ]
    assert not unexpected_failures, f"Unexpected MCP failures: {unexpected_failures}"

    # Verify zero literal host home paths in all 5 owned files
    owned_files = [
        ROOT / "intelligence" / "knowledge_retrieval.py",
        ROOT / "intelligence" / "verification_authority.py",
        ROOT / "intelligence" / "quality_assurance_auditor.py",
        ROOT / "benchmarks" / "run_quality_and_retrieval_eval.py",
        ROOT / "tests" / "test_ctf_retrieval_and_qa_audits.py",
    ]
    for fp in owned_files:
        text = fp.read_text(encoding="utf-8")
        assert HOST_HOME_MARKER not in text, f"Forbidden host home path literal found in {fp.name}"
