#!/usr/bin/env python3
"""
Integration & Verification Suite for Enterprise Intelligence Adaptation (`tests/test_enterprise_ctf_integration.py`).

Covers:
  - Section-4 12-component comparative audit (and zero offensive VAPT imports)
  - AG-12 independent verification adapter across all 6 canonical states
  - Immutable EnterpriseEvidencePackVault + AES-256-GCM encryption/decryption round-trip
  - UnifiedCTFTelemetryLedger 4-tier tool & 2-tier specialist separation (zero fabrication)
  - MCPCoordinator.validate_and_record_invocation least-privilege + schema validation
  - Dashboard /api/ctf/evidence-summary (redacted, 0 flags) & /api/admin/ctf/private-evidence (auth + ?reveal=1)
  - Unseen educational dual-DB knowledge retrieval queries
"""
from __future__ import annotations

import hashlib
import json
import os
import stat
from pathlib import Path

import pytest

from intelligence.enterprise_integration import (
    AG12CTFVerificationAdapter,
    AUDIT_CLASSIFICATIONS,
    CANONICAL_VERIFICATION_STATES,
    EnterpriseEvidencePackVault,
    UnifiedCTFTelemetryLedger,
    assert_zero_credentials_allow_flags,
    build_enterprise_comparative_audit,
    decrypt_evidence_pack,
    encrypt_evidence_pack,
)
from intelligence.knowledge_retrieval import CTFKnowledgeRetriever
from intelligence.mcp_coordinator import MCPCoordinator


def test_enterprise_comparative_audit_completeness_and_no_offensive_imports() -> None:
    audit = build_enterprise_comparative_audit()
    assert audit["component_count"] == 12
    assert audit["external_enterprise_accessed"] is False
    assert audit["banned_offensive_imports_in_intelligence"] == []
    seen_classes = set(audit["classification_counts"].keys())
    assert seen_classes == set(AUDIT_CLASSIFICATIONS)
    assert sum(audit["classification_counts"].values()) == 12
    assert audit["classification_counts"]["INCOMPATIBLE"] >= 1
    assert audit["classification_counts"]["ADAPT"] >= 2
    assert audit["classification_counts"]["REUSE"] >= 1
    required_fields = (
        "existing_ctf_implementation",
        "enterprise_equivalent",
        "capability_differences",
        "existing_regression_coverage",
        "dependency_requirements",
        "compatibility_considerations",
        "resource_requirements",
        "security_boundaries",
        "expected_benefits",
        "integration_risks",
        "required_verification",
    )
    for comp in audit["components"]:
        for fld in required_fields:
            assert comp.get(fld), f"Missing {fld} on {comp['component_id']}"


def test_ag12_verification_adapter_all_six_canonical_states() -> None:
    flag_ok = "CTF{ag12_verified_token_7788aabb}"
    flag_sha = hashlib.sha256(flag_ok.encode("utf-8")).hexdigest()
    art_bytes = b"sample-artifact-content"
    art_sha = hashlib.sha256(art_bytes).hexdigest()

    adapter = AG12CTFVerificationAdapter()

    # 1. VERIFIED (oracle + provenance + independent verifier)
    v1 = adapter.verify_record(
        challenge_id="LAB-001",
        plaintext_flag=flag_ok,
        expected_flag_sha256=flag_sha,
        proposer_id="WEB-001",
        verifier_id="VER-AGT-001",
        evidence_text="Observed token in response body after authorized check.",
        artifact_bytes=art_bytes,
        expected_artifact_sha256=art_sha,
        math_check_passed=True,
        validator_response={"valid": True, "challenge_id": "LAB-001"},
        validator_challenge_id="LAB-001",
        expected_run_id="run-1",
        record_run_id="run-1",
    )
    assert v1["canonical_state"] == "VERIFIED"
    assert v1["duplicate_suppressed"] is False

    # Duplicate evidence digest detected cleanly
    v1_dup = adapter.verify_record(
        challenge_id="LAB-001",
        plaintext_flag=flag_ok,
        expected_flag_sha256=flag_sha,
        proposer_id="WEB-001",
        verifier_id="VER-AGT-001",
        evidence_text="Observed token in response body after authorized check.",
        validator_response={"valid": True},
    )
    assert v1_dup["duplicate_suppressed"] is True

    # 2. CANDIDATE — HTTP 200 and confidence=0.99 alone MUST NOT verify!
    v_cand = adapter.verify_record(
        challenge_id="LAB-002",
        plaintext_flag="CTF{catalog_pending_9988aabb}",
        proposer_id="WEB-001",
        verifier_id="VER-AGT-001",
        evidence_text="HTTP 200 body observation",
        model_confidence=0.99,
        http_status=200,
    )
    assert v_cand["canonical_state"] == "CANDIDATE"

    # 3. INVALID — proposer == verifier (self-approval blocked)
    v_self = adapter.verify_record(
        challenge_id="LAB-003",
        plaintext_flag=flag_ok,
        expected_flag_sha256=flag_sha,
        proposer_id="VER-AGT-001",
        verifier_id="VER-AGT-001",
        evidence_text="Self-approved attempt",
        validator_response={"valid": True},
    )
    assert v_self["canonical_state"] == "INVALID"

    # 3b. INVALID — cross-challenge mismatch
    v_cross = adapter.verify_record(
        challenge_id="LAB-004",
        plaintext_flag=flag_ok,
        proposer_id="WEB-001",
        verifier_id="VER-AGT-001",
        evidence_text="Cross challenge",
        validator_response={"valid": True},
        validator_challenge_id="LAB-001",
    )
    assert v_cross["canonical_state"] == "INVALID"

    # 3c. INVALID — placeholder/decoy and failed math
    v_ph = adapter.verify_record(
        challenge_id="LAB-005",
        plaintext_flag="CTF{placeholder_example_1234}",
        proposer_id="WEB-001",
        verifier_id="VER-AGT-001",
        evidence_text="Documentation sample",
    )
    assert v_ph["canonical_state"] == "INVALID"

    # 4. UNRESOLVED — contradiction or stale run_id
    v_contra = adapter.verify_record(
        challenge_id="LAB-006",
        plaintext_flag=flag_ok,
        expected_flag_sha256=flag_sha,
        proposer_id="WEB-001",
        verifier_id="VER-AGT-001",
        evidence_text="Conflicting observation",
        validator_response={"valid": True},
        has_contradiction=True,
    )
    assert v_contra["canonical_state"] == "UNRESOLVED"

    v_stale = adapter.verify_record(
        challenge_id="LAB-006",
        plaintext_flag=flag_ok,
        expected_flag_sha256=flag_sha,
        proposer_id="WEB-001",
        verifier_id="VER-AGT-001",
        evidence_text="Prior run",
        validator_response={"valid": True},
        expected_run_id="run-2",
        record_run_id="run-1",
    )
    assert v_stale["canonical_state"] == "UNRESOLVED"

    # 5. NOT_TESTED
    v_nt = adapter.verify_record(challenge_id="LAB-007")
    assert v_nt["canonical_state"] == "NOT_TESTED"

    # 6. EVIDENCE_NOT_AVAILABLE (hash exists, plaintext not retained)
    v_ena = adapter.verify_record(
        challenge_id="LAB-008",
        plaintext_flag="",
        expected_flag_sha256=flag_sha,
        evidence_retained=False,
    )
    assert v_ena["canonical_state"] == "EVIDENCE_NOT_AVAILABLE"
    assert set(CANONICAL_VERIFICATION_STATES) == {
        "VERIFIED", "CANDIDATE", "INVALID", "UNRESOLVED", "NOT_TESTED", "EVIDENCE_NOT_AVAILABLE"
    }


def test_evidence_pack_vault_immutability_and_aes_gcm_encryption(tmp_path: Path) -> None:
    vault = EnterpriseEvidencePackVault(vault_root=tmp_path / "evidence_runs")
    sample_flag = "CTF{vault_roundtrip_test_a1b2c3d4e5f6}"
    rec = {
        "challenge_id": "LAB-010",
        "plaintext_flag": sample_flag,
        "specialist_attribution": "WEB-001",
        "model_attribution": {"provider": "offline", "api_key": "gsk_supersecret123456"},
        "execution_evidence": "GET /c/LAB-010/ -> Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "independent_validator_result": {"valid": True},
        "verification_classification": "VERIFIED",
        "workspace_association": "ws-001",
    }

    # Unencrypted run archived with 0600 and redacted public manifest
    pub = vault.archive_run(run_id="run_alpha", records=[rec])
    assert pub["record_count"] == 1
    assert pub["state_counts"]["VERIFIED"] == 1
    priv_path = tmp_path / "evidence_runs" / "run_alpha" / "private_flags.json"
    assert stat.S_IMODE(priv_path.stat().st_mode) == 0o600
    assert sample_flag not in (tmp_path / "evidence_runs" / "run_alpha" / "redacted_public_manifest.json").read_text()
    assert "gsk_supersecret" not in priv_path.read_text()

    # Immutability: reusing run_id MUST raise FileExistsError
    with pytest.raises(FileExistsError):
        vault.archive_run(run_id="run_alpha", records=[rec])

    # Encrypted run (AES-256-GCM) with passphrase round-trip + wrong passphrase rejection
    pw = "StrongTestPassphrase!99"
    pub_enc = vault.archive_run(run_id="run_encrypted", records=[rec], encryption_passphrase=pw)
    assert pub_enc["encrypted_file_present"] is True
    assert pub_enc["plaintext_file_present"] is False
    enc_path = tmp_path / "evidence_runs" / "run_encrypted" / "private_flags.enc.json"
    assert stat.S_IMODE(enc_path.stat().st_mode) == 0o600
    assert sample_flag not in enc_path.read_text()

    loaded = vault.read_private_run("run_encrypted", passphrase=pw)
    assert loaded["records"][0]["plaintext_flag"] == sample_flag

    with pytest.raises(Exception):
        vault.read_private_run("run_encrypted", passphrase="WrongPassword123")

    env_obj = encrypt_evidence_pack({"ok": True, "sample": sample_flag}, pw)
    assert decrypt_evidence_pack(env_obj, pw)["sample"] == sample_flag

    # Credential guard allows flags but blocks API keys / Bearer / cookies
    assert_zero_credentials_allow_flags(f"flag={sample_flag}")
    with pytest.raises(ValueError):
        assert_zero_credentials_allow_flags("token=gsk_aaaaaaaa")


def test_unified_telemetry_ledger_and_mcp_coordinator(tmp_path: Path) -> None:
    ledger = UnifiedCTFTelemetryLedger(log_path=tmp_path / "tel.jsonl", run_id="run_now")
    ledger.record_event(event_kind="tool_invocation", component="file", specialist_id="FOR-001", run_id="run_old", is_historical=True)
    ev = ledger.record_event(
        event_kind="mcp_operation",
        component="ctf_status",
        specialist_id="CTF-00",
        run_id="run_now",
        event_id="evt-fixed-1",
    )
    assert ev["event_id"] == "evt-fixed-1"
    dup = ledger.record_event(
        event_kind="mcp_operation",
        component="ctf_status",
        specialist_id="CTF-00",
        run_id="run_now",
        event_id="evt-fixed-1",
    )
    assert dup.get("duplicate_skipped") is True

    coord = MCPCoordinator()
    allowed_res = coord.validate_and_record_invocation(
        "CTF-00",
        "ctf_query_knowledge",
        {"query": "jwt"},
        tool_schema={"type": "object", "required": ["query"], "properties": {"query": {"type": "string"}}},
        ledger=ledger,
        run_id="run_now",
    )
    assert allowed_res["allowed"] is True and allowed_res["schema_valid"] is True

    denied_res = coord.validate_and_record_invocation("CTF-00", "ctf_independent_verify", {}, ledger=ledger, run_id="run_now")
    assert denied_res["allowed"] is False

    summary = ledger.summarize(current_run_id="run_now", registered_tools_count=315, installed_tools_count=40, integrated_tools_count=56, registered_specialists_count=324)
    assert summary["tools"]["registered_tools_count"] == 315
    assert summary["tools"]["actually_executed_count"] == 3  # ctf_status, ctf_query_knowledge, ctf_independent_verify
    assert summary["specialists"]["registered_specialists_count"] == 324
    assert summary["specialists"]["currently_active_count"] == 1
    assert summary["activity"]["historical_events"] == 1
    assert summary["activity"]["current_run_events"] == 3


def test_dashboard_evidence_summary_and_admin_private_gate(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from fastapi.testclient import TestClient
    import skill_dashboard

    vault = EnterpriseEvidencePackVault(vault_root=tmp_path / "logs" / "evidence_runs")
    secret_flag = "CTF{admin_gate_secret_flag_99aabbccddeeff}"
    vault.archive_run(
        run_id="run_dash_1",
        records=[{"challenge_id": "LAB-001", "plaintext_flag": secret_flag, "verification_classification": "VERIFIED"}],
    )
    monkeypatch.setenv("STRIX_CTF_HOME", str(tmp_path))
    monkeypatch.setenv("STRIX_ADMIN_TOKEN", "unit-admin-tok-xyz123")

    client = TestClient(skill_dashboard.app)
    # Public redacted endpoint never exposes plaintext flag
    r_pub = client.get("/api/ctf/evidence-summary")
    assert r_pub.status_code == 200
    assert r_pub.json()["plaintext_flags_exposed"] is False
    assert secret_flag not in r_pub.text

    # Admin endpoint rejects unauthenticated calls
    r_unauth = client.get("/api/admin/ctf/private-evidence?run_id=run_dash_1&reveal=1")
    assert r_unauth.status_code == 401

    # Admin endpoint masks by default
    r_masked = client.get(
        "/api/admin/ctf/private-evidence?run_id=run_dash_1",
        headers={"X-STRIX-ADMIN-TOKEN": "unit-admin-tok-xyz123"},
    )
    assert r_masked.status_code == 200
    assert r_masked.json()["reveal_active"] is False
    assert secret_flag not in r_masked.text

    # Admin endpoint reveals only with explicit ?reveal=1 and valid token
    r_rev = client.get(
        "/api/admin/ctf/private-evidence?run_id=run_dash_1&reveal=1",
        headers={"X-STRIX-ADMIN-TOKEN": "unit-admin-tok-xyz123"},
    )
    assert r_rev.status_code == 200
    assert r_rev.json()["records"][0]["plaintext_flag"] == secret_flag


def test_unseen_educational_kb_retrieval_relevance() -> None:
    ret = CTFKnowledgeRetriever()
    unseen_queries = (
        ("ecdsa repeated nonce k recovery modular inverse", "cryptography"),
        ("oauth2 pkce authorization code verifier", "web_security"),
        ("sqlite write ahead log deleted record carving", "digital_forensics"),
        ("graphql introspection alias batching query depth", "api_security"),
        ("chinese remainder theorem hastad broadcast exponent", "mathematics"),
    )
    for query, _cat in unseen_queries:
        hits = ret.query_all_kb_readonly(query, limit=3, exclude_metadata_stubs=True)
        assert len(hits) >= 1, f"Expected read-only KB hits for unseen query: {query}"
        titles = [str(h.get("title") or "") for h in hits]
        assert len(set(titles)) == len(titles), f"Expected deduplicated titles for {query}"
