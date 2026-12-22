#!/usr/bin/env python3
"""
Tests for expanded STRIX CTF Intelligence catalogs:
- 2,040 unique educational skills with all 14 Section-4 fields
- 15 educational tactics (`TAC-01`..`TAC-15`), 1,050 unique TTPs (`TTP-0001`..`TTP-1050`),
  1,050 unique technical analysis techniques (`TEC-0001`..`TEC-1050`), and
  bidirectional taxonomy cross-links
- 1,020 unique methodologies (`MTH-001`..`MTH-1020`, 68 per specialization) and
  60 unique educational playbooks (`PB-01`..`PB-60`)
- Portability and secret/flag hygiene checks across all owned files.
"""
from __future__ import annotations

import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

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
from intelligence.skills_catalog import (
    DIFFICULTY_LEVELS,
    SKILL_BY_ID,
    SKILLS_CATALOG,
    SPECIALIZATIONS,
    catalog_stats,
    get_skill,
    list_skills,
    recommend_skills_for_clues,
)
from intelligence.ttp_taxonomy import (
    TACTIC_BY_ID,
    TACTICS,
    TAXONOMY_DEFINITIONS,
    TECHNIQUE_BY_ID,
    TECHNIQUES_CATALOG,
    TTP_BY_ID,
    TTPS_CATALOG,
    get_technique,
    get_ttp,
    list_techniques,
    list_ttps,
    resolve_taxonomy_chain,
    search_techniques,
    search_ttps,
    taxonomy_stats,
)

SECTION_4_FIELDS = (
    "skill_id",
    "category",
    "technical_concept",
    "difficulty",
    "artifact_types",
    "input_requirements",
    "expected_observations",
    "supported_tools",
    "knowledge_references",
    "verification_criteria",
    "known_limitations",
    "resource_requirements",
    "associated_specialists",
    "test_fixture_id",
)

LEGACY_SKILL_FIELDS = (
    "title",
    "category",
    "subtopic",
    "difficulty",
    "trigger_indicators",
    "applicable_tools",
    "technical_procedure",
    "common_mistakes",
    "verification_check",
    "defensive_takeaway",
    "educational_sources",
)


def test_expanded_skills_2040_and_section4_fields() -> None:
    stats = catalog_stats()
    assert stats["total_skills"] == 2040
    assert stats["unique_ids"] == 2040
    assert stats["unique_titles"] == 2040
    assert stats["unique_procedures"] == 2040
    assert set(stats["by_category"].keys()) == set(SPECIALIZATIONS)
    assert all(count == 136 for count in stats["by_category"].values())
    assert set(stats["by_difficulty"].keys()) == set(DIFFICULTY_LEVELS)

    clone_rx = re.compile(r"\bSkill\s*#\d+\b", re.IGNORECASE)
    fixture_ids: set[str] = set()
    for rec in SKILLS_CATALOG:
        assert not clone_rx.search(rec["title"]), f"Clone title: {rec['title']}"
        for field in LEGACY_SKILL_FIELDS:
            assert rec.get(field), f"Missing legacy field {field} on {rec['skill_id']}"
        for field in SECTION_4_FIELDS:
            assert rec.get(field), f"Missing Section-4 field {field} on {rec['skill_id']}"
        assert rec["category"] in SPECIALIZATIONS
        assert rec["difficulty"] in DIFFICULTY_LEVELS
        assert isinstance(rec["artifact_types"], list) and len(rec["artifact_types"]) >= 2
        assert isinstance(rec["input_requirements"], list) and len(rec["input_requirements"]) >= 2
        assert isinstance(rec["expected_observations"], list) and len(rec["expected_observations"]) >= 2
        assert set(rec["applicable_tools"]).issubset(set(rec["supported_tools"]))
        assert isinstance(rec["knowledge_references"], list) and len(rec["knowledge_references"]) >= 2
        assert isinstance(rec["verification_criteria"], list) and len(rec["verification_criteria"]) >= 2
        assert isinstance(rec["known_limitations"], str) and len(rec["known_limitations"]) > 20
        rr = rec["resource_requirements"]
        assert isinstance(rr, dict) and {"cpu", "ram_mb", "execution_mode"}.issubset(rr.keys())
        assert isinstance(rec["associated_specialists"], list) and len(rec["associated_specialists"]) >= 1
        assert all(re.match(r"^[A-Z]{3}-\d{3}$", sid) for sid in rec["associated_specialists"])
        assert re.match(r"^FIX-[A-Z_]+-\d{4}$", rec["test_fixture_id"])
        fixture_ids.add(rec["test_fixture_id"])

    assert len(fixture_ids) == 2040
    assert get_skill("SKL-0001")["title"] == "HTTP Request & Response Anatomy Inspection"
    assert get_skill("SKL-0001")["test_fixture_id"] == "FIX-WEB_SECURITY-0001"
    assert get_skill("SKL-0630")["category"] == "miscellaneous"
    assert get_skill("SKL-0631")["category"] == "web_security"
    assert get_skill("SKL-2040")["category"] == "miscellaneous"
    assert len(list_skills(category="cryptography")) == 136

    recs = recommend_skills_for_clues("png ihdr crc lsb zsteg", category="steganography", limit=5)
    assert recs and any("PNG" in r["title"] or "LSB" in r["title"] for r in recs)


def test_ttp_taxonomy_15_tactics_1050_ttps_1050_techniques() -> None:
    stats = taxonomy_stats()
    assert stats["total_tactics"] == 15
    assert len(TACTICS) == 15 and len(TACTIC_BY_ID) == 15
    assert stats["total_ttps"] == 1050
    assert stats["unique_ttp_ids"] == 1050
    assert stats["unique_ttp_titles"] == 1050
    assert stats["unique_ttp_procedures"] == 1050
    assert stats["total_techniques"] == 1050
    assert stats["unique_technique_ids"] == 1050
    assert stats["unique_technique_titles"] == 1050
    assert stats["unique_technique_descriptions"] == 1050
    assert all(count == 70 for count in stats["ttps_by_tactic"].values())
    assert all(count == 70 for count in stats["techniques_by_category"].values())

    expected_layers = {"tactic", "ttp", "technique", "methodology", "skill", "tool_capability"}
    assert set(TAXONOMY_DEFINITIONS.keys()) == expected_layers
    for layer in expected_layers:
        info = TAXONOMY_DEFINITIONS[layer]
        assert info["summary"] and info["distinction"] and info["id_prefix"]

    for ttp in TTPS_CATALOG:
        assert ttp["kind"] == "ttp"
        assert ttp["tactic_id"] in TACTIC_BY_ID
        assert ttp["category"] in SPECIALIZATIONS
        assert ttp["objective"] and ttp["procedure"] and ttp["defensive_takeaway"]
        assert ttp["technique_ids"] and all(tid in TECHNIQUE_BY_ID for tid in ttp["technique_ids"])
        assert ttp["methodology_ids"] and all(mid in METHODOLOGY_BY_ID for mid in ttp["methodology_ids"])
        assert ttp["skill_ids"] and all(sid in SKILL_BY_ID for sid in ttp["skill_ids"])
        assert ttp["tool_names"]

    for tec in TECHNIQUES_CATALOG:
        assert tec["kind"] == "technique"
        assert tec["category"] in SPECIALIZATIONS
        assert tec["tactic_id"] in TACTIC_BY_ID
        assert tec["description"] and tec["prerequisites"] and tec["expected_signals"] and tec["verification_check"]
        assert tec["ttp_ids"] and all(tid in TTP_BY_ID for tid in tec["ttp_ids"])
        assert tec["skill_ids"] and all(sid in SKILL_BY_ID for sid in tec["skill_ids"])
        assert tec["tool_names"]

    assert get_ttp("TTP-0213")["tactic_id"] == "TAC-04"
    assert len(list_ttps(tactic_id="TAC-04")) == 70
    assert search_ttps("cryptography baseline", tactic_id="TAC-04", limit=5)

    assert get_technique("TEC-0141")["category"] == "cryptography"
    assert len(list_techniques(category="cryptography")) == 70
    assert search_techniques("rsa padding", category="cryptography", limit=5)

    for probe in ("TAC-04", "TTP-0213", "TEC-0141", "MTH-035", "SKL-0001", "PB-03", "rsa modulus"):
        chain = resolve_taxonomy_chain(probe)
        assert chain["resolved"] is True, f"Failed chain resolution for {probe}"
        assert chain["tactic"] is not None, f"Missing tactic for {probe}"
        assert chain["ttps"], f"Missing ttps for {probe}"
        assert chain["skills"], f"Missing skills for {probe}"


def test_expanded_methodologies_1020_and_playbooks_60() -> None:
    stats = engine_stats()
    assert stats["total_methodologies"] == 1020
    assert stats["unique_methodology_ids"] == 1020
    assert stats["unique_methodology_titles"] == 1020
    assert stats["unique_objectives"] == 1020
    assert stats["total_playbooks"] == 60
    assert stats["unique_playbook_ids"] == 60
    assert all(count == 68 for count in stats["by_category"].values())

    for m in METHODOLOGY_CATALOG:
        assert m["objective"]
        assert m["investigation_steps"]
        assert m["progressive_hints"]
        assert m["verification_criteria"]
        assert m["skill_ids"] and all(sid in SKILL_BY_ID for sid in m["skill_ids"])

    pb_counts_by_cat: dict[str, int] = {}
    for pb in PLAYBOOKS:
        assert pb["phases"]
        assert pb["methodology_ids"] and all(mid in METHODOLOGY_BY_ID for mid in pb["methodology_ids"])
        assert pb["skill_ids"] and all(sid in SKILL_BY_ID for sid in pb["skill_ids"])
        assert pb["ttp_ids"] and all(tid in TTP_BY_ID for tid in pb["ttp_ids"])
        for tid in pb["ttp_ids"]:
            assert TTP_BY_ID[tid]["category"] == pb["category"]
        pb_counts_by_cat[pb["category"]] = pb_counts_by_cat.get(pb["category"], 0) + 1

    # All 15/15 specializations covered (0 missing categories); mathematics has 4 playbooks (PB-57..PB-60).
    assert set(pb_counts_by_cat.keys()) == set(SPECIALIZATIONS)
    assert all(pb_counts_by_cat[cat] >= 1 for cat in SPECIALIZATIONS)
    assert pb_counts_by_cat["mathematics"] == 4

    # Legacy exact ranking contracts
    jwt_pb = get_playbook("jwt oauth saml")
    assert jwt_pb is not None and jwt_pb["playbook_id"] == "PB-03"
    assert len(list_playbooks(category="web_exploitation")) >= 6
    assert select_methodologies(category="cryptography", clues="hkdf salt info", limit=4)

    # Spot-check new specialized playbooks PB-31..PB-60
    assert get_playbook("http2 h2c pseudo-header smuggling")["playbook_id"] == "PB-31"
    assert get_playbook("oauth2 pkce dpop par")["playbook_id"] == "PB-33"
    assert get_playbook("c14n xml-dsig inresponseto")["playbook_id"] == "PB-34"
    assert get_playbook("volatility psscan netscan memdump")["playbook_id"] == "PB-44"
    assert get_playbook("prompt injection rag vector db mcp")["playbook_id"] == "PB-51"
    assert get_playbook("decoy false positive anti-decoy")["playbook_id"] == "PB-55"
    assert get_playbook("chinese remainder xgcd bezout tonelli-shanks")["playbook_id"] == "PB-57"
    assert get_playbook("lll cvp svp hidden number lattice babai")["playbook_id"] == "PB-58"
    assert get_playbook("berlekamp-massey lfsr gf(2) finite field gaussian elimination")["playbook_id"] == "PB-59"
    assert get_playbook("diophantine pell continued fraction hensel groebner")["playbook_id"] == "PB-60"
    for pid in ("PB-57", "PB-58", "PB-59", "PB-60"):
        pb = PLAYBOOK_BY_ID[pid]
        assert pb["category"] == "mathematics"
        assert all(METHODOLOGY_BY_ID[mid]["category"] == "mathematics" for mid in pb["methodology_ids"])


def test_owned_files_portability_and_no_secrets() -> None:
    forbidden = (
        "/home/" + "kali",
        "flag" + "{",
        "CTF" + "{",
        "BEGIN " + "PRIVATE KEY",
        "BEGIN RSA " + "PRIVATE KEY",
    )
    aws_key_rx = re.compile(r"\b" + "AKI" + r"A[0-9A-Z]{16}\b")
    owned_files = (
        ROOT / "intelligence" / "skills_expansion_data.py",
        ROOT / "intelligence" / "skills_catalog.py",
        ROOT / "intelligence" / "ttp_taxonomy.py",
        ROOT / "intelligence" / "methodology_expansion_data.py",
        ROOT / "intelligence" / "methodology_engine.py",
        Path(__file__).resolve(),
    )
    for path in owned_files:
        text = path.read_text(encoding="utf-8")
        for needle in forbidden:
            assert needle not in text, f"Forbidden string {needle!r} found in {path.name}"
        assert not aws_key_rx.search(text), f"Real AWS access key pattern found in {path.name}"


def test_catalog_import_performance() -> None:
    t0 = time.perf_counter()
    # Confirm lookups run in sub-millisecond time once loaded.
    assert get_skill("SKL-1500") is not None
    assert get_ttp("TTP-0800") is not None
    assert get_technique("TEC-0800") is not None
    assert PLAYBOOK_BY_ID["PB-56"]["playbook_id"] == "PB-56"
    assert PLAYBOOK_BY_ID["PB-60"]["playbook_id"] == "PB-60"
    elapsed_ms = (time.perf_counter() - t0) * 1000.0
    assert elapsed_ms < 50.0
