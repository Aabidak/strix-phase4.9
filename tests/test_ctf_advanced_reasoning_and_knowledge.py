#!/usr/bin/env python3
"""
Tests for Module Group B:
  - Verifiable knowledge & methodology application in ReasoningTrace.knowledge_applied
    (skills_catalog, methodology_engine incl. math playbooks, protocol_format_refs,
    tool_intelligence, read-only FTS5 KB non-stub records, verification_authority)
  - All 12 Section-6 educational reasoning capabilities in UnifiedCTFBrain.analyze_educational_challenge
    (ECDSA nonce reuse + negative controls, XOR keystream recovery, 11 source/protocol cues,
    cross-specialist consultations, contradiction detection forcing high uncertainty,
    strict closed+unclosed <think> / reasoning_content stripping)
  - Compact <= 280-token live web knowledge hint injection in LLMSpecialistReasoner.propose_web_investigation_actions
"""
from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from intelligence.context_manager import estimate_tokens
from intelligence.llm_reasoner import (
    LLMSpecialistReasoner,
    _is_thinking_model,
    _resolve_adaptive_max_tokens,
)
from intelligence.methodology_engine import METHODOLOGY_BY_ID, PLAYBOOK_BY_ID
from intelligence.protocol_format_refs import REF_BY_ID
from intelligence.reasoning_coordinator import ReasoningCoordinator
from intelligence.skills_catalog import SKILL_BY_ID
from intelligence.tool_intelligence import TOOL_BY_NAME
from intelligence.unified_ctf_brain import (
    UnifiedCTFBrain,
    recover_xor_keystream,
    verify_ecdsa_nonce_reuse,
)
from intelligence.verification_authority import IndependentVerificationAuthority


class _CaptureRouter:
    def __init__(self, model: str = "gemini-2.5-flash") -> None:
        self._model = model

    def route_challenge(self, **kwargs):
        mod = self._model

        class _Dec:
            provider = "mock_provider"
            model = mod
            tier = "tier_2_balanced"
            fallback_chain: list[dict[str, str]] = []
            offline_fallback = False

        return _Dec()


class _CaptureClient:
    def __init__(self, payload: dict[str, Any]) -> None:
        self._payload = payload
        self.calls: list[dict[str, Any]] = []

    def chat(self, messages, *, targets=None, max_tokens=1024, **kwargs) -> dict[str, Any]:
        self.calls.append({"messages": list(messages), "max_tokens": max_tokens})
        return {
            "ok": True,
            "provider": "mock_provider",
            "model": "mock-fast",
            "content": json.dumps(self._payload),
            "parsed_json": dict(self._payload),
            "reasoning_content": "PRIVATE_TOP_LEVEL_COT_DO_NOT_LEAK",
            "usage": {"prompt_tokens": 180, "completion_tokens": 40, "total_tokens": 220},
            "latency_ms": 9.0,
            "cost_usd": 0.0,
            "offline_fallback": False,
        }


def test_ecdsa_nonce_reuse_valid_and_negative_controls() -> None:
    # secp256k1 prime order q (unseen synthetic scalar & nonce)
    q = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
    x_true = 0x3A91C4D8E27B1056F4C28819D04AB37E51C98021F64E2D73B8A054192C6E7F11
    k_true = 0x55AA12349876FEDC112233445566778899AABBCCDDEEFF001122334455667789
    r_shared = 0x71B42A9F880312C5D6E7F8091A2B3C4D5E6F708192A3B4C5D6E7F8091A2B3C4D

    msg1 = "educational-alpha-statement-v1"
    msg2 = "educational-beta-statement-v2"
    z1 = int.from_bytes(hashlib.sha256(msg1.encode("utf-8")).digest(), "big") % q
    z2 = int.from_bytes(hashlib.sha256(msg2.encode("utf-8")).digest(), "big") % q
    k_inv = pow(k_true, -1, q)
    s1 = (k_inv * (z1 + r_shared * x_true)) % q
    s2 = (k_inv * (z2 + r_shared * x_true)) % q

    brain = UnifiedCTFBrain()
    ok_res = brain.analyze_educational_challenge(
        "EDU-ECDSA-OK",
        "Repeated Nonce Audit",
        "Two ECDSA signatures over secp256k1 share the exact same r value.",
        math_inputs=[
            {
                "kind": "ecdsa_nonce_reuse",
                "label": "secp256k1_reuse",
                "q": q,
                "sig1": {"msg": msg1, "r": r_shared, "s": s1},
                "sig2": {"msg": msg2, "r": r_shared, "s": s2},
                "expected_k": k_true,
                "expected_x": x_true,
            }
        ],
    )
    assert ok_res["math_checks_all_valid"] is True
    ec_out = ok_res["math_checks"][0]["result"]
    assert ec_out["valid"] is True
    assert ec_out["k"] == k_true
    assert ec_out["x"] == x_true
    assert ok_res["uncertainty"]["level"] == "low"
    assert ok_res["hypothesis_assessment"]["review_status"] == "verified_deterministic"
    assert ok_res["hypothesis_assessment"]["self_certified"] is False

    # Integer hash inputs (h1/h2) also work directly
    direct_h = verify_ecdsa_nonce_reuse(
        {"q": q, "r": r_shared, "s1": s1, "s2": s2, "h1": z1, "h2": z2}
    )
    assert direct_h["valid"] is True and direct_h["x"] == x_true and direct_h["k"] == k_true

    # Negative controls: tampered composite modulus q + 1, mismatched r, identical s, out-of-range s
    bad_mod = brain.analyze_educational_challenge(
        "EDU-ECDSA-BAD",
        "Tampered Modulus Audit",
        "Check negative control with composite modulus.",
        math_inputs=[
            {
                "kind": "ecdsa_nonce_reuse",
                "label": "tampered_q",
                "q": q + 1,  # even / composite!
                "sig1": {"h": z1, "r": r_shared, "s": s1},
                "sig2": {"h": z2, "r": r_shared, "s": s2},
            }
        ],
    )
    assert bad_mod["math_checks_all_valid"] is False
    assert bad_mod["math_checks"][0]["result"]["valid"] is False
    assert bad_mod["contradictions"]
    assert bad_mod["uncertainty"]["level"] == "high"
    assert bad_mod["hypothesis_assessment"]["review_status"] == "review_required"

    assert verify_ecdsa_nonce_reuse(
        {"q": q, "sig1": {"h": z1, "r": r_shared, "s": s1}, "sig2": {"h": z2, "r": r_shared + 1, "s": s2}}
    )["valid"] is False
    assert verify_ecdsa_nonce_reuse(
        {"q": q, "sig1": {"h": z1, "r": r_shared, "s": s1}, "sig2": {"h": z1, "r": r_shared, "s": s1}}
    )["valid"] is False
    assert verify_ecdsa_nonce_reuse(
        {"q": q, "sig1": {"h": z1, "r": r_shared, "s": q + 5}, "sig2": {"h": z2, "r": r_shared, "s": s2}}
    )["valid"] is False


def test_xor_keystream_recovery_and_negative_control() -> None:
    stream = bytes.fromhex("9f3a71c408e25b16d94c22a17f0b6e8355c13d92ab440fe8")
    known_pt = b"HEADER:educ-sample-01234"
    secret_pt = b"PAYLOAD:verify-ok-987654"
    ct1 = bytes(p ^ k for p, k in zip(known_pt, stream))
    ct2 = bytes(p ^ k for p, k in zip(secret_pt, stream))

    brain = UnifiedCTFBrain()
    res = brain.analyze_educational_challenge(
        "EDU-XOR-01",
        "Two-Time Pad Diagnostic",
        "Stream cipher reused the same XOR keystream across two frames.",
        math_inputs=[
            {
                "kind": "xor_keystream",
                "label": "frame_xor_recovery",
                "known_plaintext": known_pt.decode("ascii"),
                "known_ciphertext_hex": ct1.hex(),
                "target_ciphertext_hex": ct2.hex(),
                "expected_plaintext": secret_pt.decode("ascii"),
            }
        ],
    )
    assert res["math_checks_all_valid"] is True
    xr = res["math_checks"][0]["result"]
    assert xr["valid"] is True
    assert xr["keystream_hex"] == stream.hex()
    assert xr["recovered_target_text"] == secret_pt.decode("ascii")
    assert res["uncertainty"]["level"] == "low"

    # Repeating-key XOR recovery
    rep_key = b"K3y!"
    pt_a = b"alpha=12;beta=34"
    pt_b = b"gamma=56;delta=7"
    rep_res = recover_xor_keystream(
        {
            "known_plaintext": pt_a,
            "known_ciphertext": bytes(b ^ rep_key[i % len(rep_key)] for i, b in enumerate(pt_a)),
            "target_ciphertext": bytes(b ^ rep_key[i % len(rep_key)] for i, b in enumerate(pt_b)),
            "key_length": len(rep_key),
            "expected_key_hex": rep_key.hex(),
            "expected_plaintext": pt_b.decode("ascii"),
        }
    )
    assert rep_res["valid"] is True
    assert rep_res["repeating_period"] == len(rep_key)
    assert rep_res["recovered_target_text"] == pt_b.decode("ascii")

    # Negative control: known_plaintext longer than known_ciphertext
    bad_xor = recover_xor_keystream(
        {"known_plaintext": "too long text", "known_ciphertext_hex": "010203"}
    )
    assert bad_xor["valid"] is False


def test_source_and_protocol_comprehension_all_11_cues() -> None:
    brain = UnifiedCTFBrain()
    snippet_api_cache = (
        "token = jwt.decode(tok, options={'verify_signature': False})\n"
        "auth_url = f'/oauth/authorize?redirect_uri={cb}&code_challenge={ch}'\n"
        "query = '{ __schema { types { name } } }'  # GraphQL introspection\n"
        "resp.headers['X-Cache'] = 'HIT'; resp.headers['Vary'] = 'Origin'\n"
    )
    res_api = brain.analyze_educational_challenge(
        "EDU-WEB-API-01",
        "Federated API & Cache Review",
        "Audit JWT verification, OAuth2 PKCE redirect_uri, GraphQL schema, and CDN cache headers.",
        source_snippet=snippet_api_cache,
    )
    found_ids = {p["pattern_id"] for p in res_api["source_patterns"]}
    assert {"jwt", "oauth", "graphql", "web_cache"} <= found_ids
    proto_names = " ".join(r["name"] for r in res_api["protocol_interpretation"]).lower()
    assert "jwt" in proto_names
    assert "oauth" in proto_names
    assert "graphql" in proto_names
    assert "http" in proto_names

    snippet_misc = (
        "cursor.execute(f'SELECT * FROM items WHERE name = {q}')\n"
        "return render_template_string(user_tpl)\n"
        "ws_url = 'ws://example.local/chat'  # Upgrade: websocket\n"
        "resp.headers['X-Echo'] = raw_val  # possible CRLF %0d%0a\n"
        "writer = csv.writer(buf); writer.writerow([user_cell])\n"
        "rx = re.compile(r'(a+)+$')\n"
        "doc = '<svg xmlns=\"http://www.w3.org/2000/svg\"><foreignObject/></svg>'\n"
    )
    res_misc = brain.analyze_educational_challenge(
        "EDU-WEB-MISC-01",
        "Multi-Pattern Code Review",
        "Static defensive audit across template, SQL, WS, CRLF, CSV, regex, and SVG handlers.",
        source_snippet=snippet_misc,
    )
    misc_ids = {p["pattern_id"] for p in res_misc["source_patterns"]}
    assert {"sql_injection", "ssti", "websocket", "crlf", "csv_injection", "redos", "svg_xxe"} <= misc_ids


def test_cross_specialist_consultation_and_contradiction_forces_high_uncertainty() -> None:
    brain = UnifiedCTFBrain()
    res = brain.analyze_educational_challenge(
        "EDU-CONTRA-01",
        "Conflicting Evidence Arbitration",
        "Review two specialist claims disagreeing on HTTP response status.",
        artifacts=["capture.pcap", "notes.txt"],
        evidence_items=[
            {"artifact_or_url": "/api/check", "kind": "verdict", "summary": "VERIFIED", "produced_by": "WEB-001"},
            {"artifact_or_url": "/api/check", "kind": "verdict", "summary": "INVALID", "produced_by": "NET-001"},
        ],
    )
    roles = {c["role"] for c in res["cross_specialist_consultations"]}
    assert {"primary_specialist", "alternative_hypothesis_reviewer", "independent_verifier"} <= roles
    verifier_entry = next(c for c in res["cross_specialist_consultations"] if c["role"] == "independent_verifier")
    primary_entry = next(c for c in res["cross_specialist_consultations"] if c["role"] == "primary_specialist")
    assert verifier_entry["can_verify_flags"] is True
    assert verifier_entry["specialist_id"] != primary_entry["specialist_id"]
    assert res["contradictions"]
    assert res["uncertainty"]["level"] == "high"
    assert res["uncertainty"]["score"] >= 0.75
    assert res["hypothesis_assessment"]["review_status"] == "review_required"


def test_strict_non_cot_stripping_closed_and_unclosed() -> None:
    brain = UnifiedCTFBrain()
    res = brain.analyze_educational_challenge(
        "EDU-COT-01",
        "Audit <think>SECRET_CLOSED_TRACE</think> Handler",
        "Inspect endpoint <think>SECRET_UNCLOSED_DESC",
        source_snippet="jwt.decode(t) # <think>SECRET_SNIPPET_TRACE</think>",
        evidence_items=[
            {
                "summary": "Header ok <think>SECRET_EV_TRACE",
                "reasoning_content": "SECRET_EV_REASONING_CONTENT",
                "thought_trace": "SECRET_THOUGHT_TRACE",
            }
        ],
    )
    dumped = json.dumps(res)
    for forbidden in (
        "<think",
        "SECRET_CLOSED_TRACE",
        "SECRET_UNCLOSED_DESC",
        "SECRET_SNIPPET_TRACE",
        "SECRET_EV_TRACE",
        "SECRET_EV_REASONING_CONTENT",
        "SECRET_THOUGHT_TRACE",
        "reasoning_content",
        "thought_trace",
        "chain_of_thought",
    ):
        assert forbidden not in dumped

    # Also confirm live web proposal strips closed/unclosed <think> from hypothesis, contradictions, rationale
    client = _CaptureClient(
        {
            "reasoning_capability": "protocol_interpretation",
            "hypothesis": "Check schema <think>HIDDEN_CLOSED</think> next <think>HIDDEN_OPEN",
            "contradictions": ["Mismatch <think>HIDDEN_CONTRA</think>"],
            "uncertainty": 0.4,
            "reasoning_content": "HIDDEN_JSON_COT",
            "actions": [
                {
                    "method": "GET",
                    "path": "/health",
                    "rationale": "Baseline <think>HIDDEN_RATIONALE</think>",
                }
            ],
        }
    )
    reasoner = LLMSpecialistReasoner(router=_CaptureRouter(), client=client)
    w_res = reasoner.propose_web_investigation_actions(
        challenge_title="CoT Strip Web",
        challenge_description="Check non-CoT guarantee",
        target_url="http://127.0.0.1:8080/c/1/",
        use_cache=False,
    )
    w_dump = json.dumps(w_res)
    for forbidden in (
        "<think",
        "HIDDEN_CLOSED",
        "HIDDEN_OPEN",
        "HIDDEN_CONTRA",
        "HIDDEN_JSON_COT",
        "HIDDEN_RATIONALE",
        "PRIVATE_TOP_LEVEL_COT_DO_NOT_LEAK",
        "reasoning_content",
    ):
        assert forbidden not in w_dump


def test_reasoning_trace_verifiable_knowledge_citations_and_math_playbook() -> None:
    coord = ReasoningCoordinator()
    iva = IndependentVerificationAuthority()
    valid_vs_ids = {s["strategy_id"] for s in iva.list_strategies()}

    # Math / Lattice / CRT challenge should resolve a math playbook (PB-57..PB-60)
    trace_math = coord.run_workflow(
        challenge_id="EDU-MATH-01",
        title="Lattice & CRT Congruence Challenge",
        description="Use CRT, Chinese Remainder Theorem, modular arithmetic, xgcd, and LLL lattice reduction.",
        artifacts=["params.txt"],
        category_hint="math",
    )
    td = trace_math.to_dict()
    # Backward-compatible keys preserved
    for key in (
        "challenge_id", "primary_category", "secondary_categories", "category_scores",
        "sanitized_brief", "injection_flags", "team", "tasks", "hypotheses",
        "contradictions", "correlation_links", "candidate_assessments", "verdict",
        "verifier_id", "proposer_ids", "conclusion", "evidence_ids", "steps",
        "skipped_duplicate_fingerprints", "knowledge_applied",
    ):
        assert key in td

    ka = td["knowledge_applied"]
    assert 1 <= len(ka["skill_ids"]) <= 4
    assert all(sid in SKILL_BY_ID for sid in ka["skill_ids"])
    assert 1 <= len(ka["methodology_ids"]) <= 2
    assert all(mid in METHODOLOGY_BY_ID for mid in ka["methodology_ids"])
    assert ka["playbook_id"] in PLAYBOOK_BY_ID
    assert ka["playbook"]["category"] == "mathematics"
    assert ka["protocol_ref_ids"] and all(rid in REF_BY_ID for rid in ka["protocol_ref_ids"])
    assert ka["tool_names"] and all(tn in TOOL_BY_NAME for tn in ka["tool_names"])
    assert ka["verification_strategy_ids"] and all(vid in valid_vs_ids for vid in ka["verification_strategy_ids"])
    assert len(ka["kb_records"]) <= 3
    kb_ids = [r["doc_id"] for r in ka["kb_records"]]
    assert len(kb_ids) == len(set(kb_ids))
    assert all(r.get("kb_kind") != "semgrep_rule" for r in ka["kb_records"])
    assert ka["decomposed_subgoals"]
    assert ka["identified_concepts"]
    assert ka["constraints"]
    assert ka["uncertainty_estimate"]["level"] in {"low", "medium", "high"}
    assert len(ka["cross_specialist_consultations"]) == 3

    # Web/API/GraphQL challenge also cites real catalogs cleanly
    trace_web = coord.run_workflow(
        challenge_id="EDU-API-01",
        title="GraphQL & JWT Schema Audit",
        description="Inspect GraphQL introspection __schema, Bearer JWT RS256 headers, and OAuth2 redirect_uri.",
        artifacts=["schema.json"],
        category_hint="web",
    )
    ka_web = trace_web.knowledge_applied
    assert all(sid in SKILL_BY_ID for sid in ka_web["skill_ids"])
    assert ka_web["playbook_id"] in PLAYBOOK_BY_ID
    assert all(rid in REF_BY_ID for rid in ka_web["protocol_ref_ids"])


def test_propose_web_actions_compact_knowledge_hints_and_budgets() -> None:
    # Preserve _THINKING_MODEL_TOKENS (qwen3.8 excluded) and 1400/1200/950 budgets
    assert _is_thinking_model("qwen/qwen3.8-27b") is False
    assert _resolve_adaptive_max_tokens("web", None, "openai/gpt-oss-120b") == 1400
    assert _resolve_adaptive_max_tokens("artifact", None, "openai/gpt-oss-120b") == 1200
    assert _resolve_adaptive_max_tokens("structured", None, "openai/gpt-oss-120b") == 950
    assert _resolve_adaptive_max_tokens("web", None, "gemini-2.5-flash") == 950

    client = _CaptureClient(
        {
            "reasoning_capability": "protocol_interpretation",
            "hypothesis": "Inspect GraphQL & JWT headers",
            "uncertainty": 0.45,
            "actions": [{"method": "GET", "path": "/graphql", "rationale": "schema check"}],
        }
    )
    reasoner = LLMSpecialistReasoner(router=_CaptureRouter(model="gemini-2.5-flash"), client=client)
    res1 = reasoner.propose_web_investigation_actions(
        challenge_title="GraphQL JWT Portal",
        challenge_description="OAuth2 PKCE redirect_uri and JWT Bearer tokens guard /graphql.",
        target_url="http://127.0.0.1:9000/c/web1/",
        endpoints=["/oauth/authorize", "/graphql"],
        jwts_summary="RS256 kid=k1",
    )
    res2 = reasoner.propose_web_investigation_actions(
        challenge_title="GraphQL JWT Portal",
        challenge_description="OAuth2 PKCE redirect_uri and JWT Bearer tokens guard /graphql.",
        target_url="http://127.0.0.1:9000/c/web1/",
        endpoints=["/oauth/authorize", "/graphql"],
        jwts_summary="RS256 kid=k1",
    )
    assert res1["ok"] is True
    assert res2["cache_hit"] is True
    assert len(client.calls) == 1
    assert client.calls[0]["max_tokens"] == 950

    ka_meta = res1["knowledge_applied"]
    assert 1 <= len(ka_meta["skill_ids"]) <= 3
    assert all(sid in SKILL_BY_ID for sid in ka_meta["skill_ids"])
    assert 1 <= len(ka_meta["playbook_ids"]) <= 1
    assert all(pbid in PLAYBOOK_BY_ID for pbid in ka_meta["playbook_ids"])
    assert 1 <= len(ka_meta["protocol_ref_ids"]) <= 2
    assert all(rid in REF_BY_ID for rid in ka_meta["protocol_ref_ids"])
    assert ka_meta["hint_tokens"] <= 280
    # Ensure IDs-only metadata (no bloated text lists)
    assert set(ka_meta.keys()) == {"skill_ids", "playbook_ids", "protocol_ref_ids", "hint_tokens"}

    sent_prompt = client.calls[0]["messages"][1]["content"]
    assert "Applied Knowledge Hints:" in sent_prompt
    marker_idx = sent_prompt.index("Applied Knowledge Hints:")
    tail = sent_prompt[marker_idx + len("Applied Knowledge Hints:") :].strip()
    hints_block = tail.split("\n\n", 1)[0]
    assert estimate_tokens(hints_block) <= 280
    assert any(sid in hints_block for sid in ka_meta["skill_ids"])
    assert ka_meta["playbook_ids"][0] in hints_block
    assert any(rid in hints_block for rid in ka_meta["protocol_ref_ids"])
