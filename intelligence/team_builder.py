#!/usr/bin/env python3
"""
Dynamic team builder selecting 5–9 specialists from the 240-specialist registry.

Cleanly separates total registered specialists (240) from concurrently executing
agents (``max_concurrent_agents``, default 4, range 1..16) and enforces verifier
independence (``can_verify_flags=True`` and distinct from proposers).
"""
from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any

from intelligence.contracts import EvidenceRecord, OperatingProfile, SpecialistProfile
from intelligence.specialist_registry_236 import (
    CATEGORY_TO_DIVISION,
    CTFSpecialistRegistry,
    build_default_registry,
)

_MATH_HEAVY_DIVISIONS: frozenset[str] = frozenset(
    {
        "cryptography",
        "binary_analysis_pwn",
        "programming_math_misc",
        "reverse_engineering",
    }
)

_MATH_KEYWORDS: frozenset[str] = frozenset(
    {
        "rsa", "ecc", "curve", "lattice", "lll", "crt", "mod", "xor", "prng",
        "lcg", "mt19937", "polynomial", "matrix", "gf2", "z3", "smt", "sat",
        "prime", "factor", "discrete", "log", "cipher", "aes", "hmac", "hash",
        "math", "dp", "graph", "combinatorics", "crc", "checksum",
    }
)

_VERIFIER_BY_DIVISION: dict[str, tuple[str, ...]] = {
    "web_api_security": ("ORC-014", "ORC-008", "ORC-016"),
    "cryptography": ("ORC-010", "ORC-008", "ORC-016"),
    "reverse_engineering": ("ORC-011", "ORC-009", "ORC-016"),
    "binary_analysis_pwn": ("ORC-011", "ORC-009", "ORC-016"),
    "digital_forensics": ("ORC-012", "ORC-009", "ORC-016"),
    "steganography": ("ORC-012", "ORC-008", "ORC-016"),
    "network_packet_analysis": ("ORC-013", "ORC-012", "ORC-016"),
    "osint_datasets": ("ORC-015", "ORC-016", "ORC-008"),
    "cloud_container_config": ("ORC-009", "ORC-014", "ORC-016"),
    "programming_math_misc": ("ORC-009", "ORC-010", "ORC-016"),
    "educational_guidance_writeups": ("ORC-009", "ORC-016", "ORC-008"),
    "orchestration_planning_verification": ("ORC-016", "ORC-015", "ORC-008"),
}

_EXT_TO_HINT: dict[str, str] = {
    "pcap": "pcap",
    "pcapng": "pcapng",
    "har": "har",
    "png": "png",
    "jpg": "jpeg",
    "jpeg": "jpeg",
    "gif": "gif",
    "bmp": "bmp",
    "wav": "wav",
    "mp3": "spectrogram",
    "svg": "svg",
    "pdf": "pdf",
    "docx": "ooxml",
    "xlsx": "ooxml",
    "zip": "archive",
    "tar": "archive",
    "7z": "archive",
    "gz": "archive",
    "sqlite": "sqlite",
    "db": "sqlite",
    "evtx": "evtx",
    "pem": "asn.1 pem",
    "der": "asn.1 der",
    "jwk": "jwt jwk",
    "elf": "elf",
    "exe": "pe32 pe64",
    "dll": "pe32 pe64",
    "pyc": "pyc",
    "jar": "jar",
    "apk": "apk",
    "wasm": "wasm",
    "js": "javascript",
    "map": "source map",
    "yaml": "yaml kubernetes",
    "yml": "yaml ci",
    "tf": "terraform",
    "tfstate": "terraform state",
    "env": "env config",
    "eml": "email mime",
    "plist": "plist",
    "raw": "memory dump",
    "dmp": "memory dump",
    "core": "core dump",
    "bf": "brainfuck",
    "cnf": "sat cnf",
    "smt2": "smt z3",
}


_EXTRA_CATEGORY_ALIASES: dict[str, str] = {
    "web_exploitation": "web_api_security",
    "web_security": "web_api_security",
    "api_security": "web_api_security",
    "ai_security": "web_api_security",
    "digital_forensics": "digital_forensics",
    "binary_exploitation": "binary_analysis_pwn",
    "binary_analysis": "binary_analysis_pwn",
    "network_analysis": "network_packet_analysis",
    "network_forensics": "network_packet_analysis",
    "osint": "osint_datasets",
    "cloud_security": "cloud_container_config",
    "container_security": "cloud_container_config",
    "linux_system": "cloud_container_config",
    "programming_algorithmic": "programming_math_misc",
    "mathematics": "programming_math_misc",
    "miscellaneous": "programming_math_misc",
    "web_api_security": "web_api_security",
    "binary_analysis_pwn": "binary_analysis_pwn",
    "network_packet_analysis": "network_packet_analysis",
    "osint_datasets": "osint_datasets",
    "cloud_container_config": "cloud_container_config",
    "programming_math_misc": "programming_math_misc",
    "educational_guidance_writeups": "educational_guidance_writeups",
    "orchestration_planning_verification": "orchestration_planning_verification",
}


def _normalize_division(category: str) -> str:
    key = (category or "programming_math_misc").strip().lower().replace("-", "_").replace(" ", "_")
    if key in _EXTRA_CATEGORY_ALIASES:
        return _EXTRA_CATEGORY_ALIASES[key]
    return CATEGORY_TO_DIVISION.get(key, key if key in CATEGORY_TO_DIVISION.values() else "programming_math_misc")


def _extract_format_hints(artifacts: list[str] | None) -> list[str]:
    hints: list[str] = []
    if not artifacts:
        return hints
    for item in artifacts:
        lower = str(item).lower()
        base = lower.rsplit("/", 1)[-1]
        if base == "dockerfile":
            hints.append("dockerfile")
            continue
        if "." in base:
            ext = base.rsplit(".", 1)[-1]
            if ext in _EXT_TO_HINT:
                hints.append(_EXT_TO_HINT[ext])
            else:
                hints.append(ext)
    return hints


@dataclass
class TeamMember:
    """One assigned specialist role inside a challenge team."""

    role: str
    specialist_id: str
    division: str
    name: str
    specialization: str
    can_verify_flags: bool
    reason: str

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class SpecialistTeam:
    """Active 5–9 specialist roster bound to one challenge."""

    challenge_id: str
    primary_category: str
    primary_division: str
    secondary_categories: list[str] = field(default_factory=list)
    members: list[TeamMember] = field(default_factory=list)
    max_concurrent_agents: int = 4
    registered_pool_size: int = 240
    verifier_id: str = ""
    proposer_ids: list[str] = field(default_factory=list)
    operating_profile: str = OperatingProfile.BALANCED.value
    revision: int = 1
    reassignment_history: list[dict[str, Any]] = field(default_factory=list)

    def member_ids(self) -> list[str]:
        return [m.specialist_id for m in self.members]

    def get_by_role(self, role: str) -> TeamMember | None:
        for m in self.members:
            if m.role == role:
                return m
        return None

    def active_concurrency_limit(self) -> int:
        return min(self.max_concurrent_agents, len(self.members)) if self.members else 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "challenge_id": self.challenge_id,
            "primary_category": self.primary_category,
            "primary_division": self.primary_division,
            "secondary_categories": list(self.secondary_categories),
            "members": [m.to_dict() for m in self.members],
            "max_concurrent_agents": self.max_concurrent_agents,
            "effective_concurrency": self.active_concurrency_limit(),
            "registered_pool_size": self.registered_pool_size,
            "verifier_id": self.verifier_id,
            "proposer_ids": list(self.proposer_ids),
            "operating_profile": self.operating_profile,
            "revision": self.revision,
            "reassignment_history": list(self.reassignment_history),
        }


class DynamicTeamSelector:
    """Constructs and dynamically rebalances 5–9 specialist challenge teams."""

    def __init__(
        self,
        registry: CTFSpecialistRegistry | None = None,
        max_concurrent_agents: int = 4,
    ) -> None:
        if not (1 <= max_concurrent_agents <= 16):
            raise ValueError("max_concurrent_agents must be between 1 and 16")
        self.registry = registry if registry is not None else build_default_registry()
        self.max_concurrent_agents = int(max_concurrent_agents)

    def _pick_unique(
        self,
        candidates: list[SpecialistProfile],
        used: set[str],
        exclude: set[str] | None = None,
    ) -> SpecialistProfile | None:
        blocked = exclude or set()
        for prof in candidates:
            if prof.specialist_id not in used and prof.specialist_id not in blocked:
                return prof
        return None

    def _select_primary(
        self,
        division: str,
        keywords: str,
        used: set[str],
    ) -> SpecialistProfile:
        if keywords.strip():
            hits = self.registry.search(keywords, division=division, limit=10)
            chosen = self._pick_unique(hits, used)
            if chosen is not None:
                return chosen
        div_members = self.registry.list_by_division(division)
        chosen = self._pick_unique(div_members, used)
        if chosen is not None:
            return chosen
        fallback = self._pick_unique(self.registry.all(), used)
        if fallback is None:
            raise RuntimeError("Specialist registry is empty")
        return fallback

    def _select_artifact_analyst(
        self,
        division: str,
        artifacts: list[str] | None,
        used: set[str],
    ) -> SpecialistProfile:
        hints = _extract_format_hints(artifacts)
        if hints:
            query = " ".join(hints)
            hits = self.registry.search(query, division=division, limit=8)
            chosen = self._pick_unique(hits, used)
            if chosen is not None:
                return chosen
            global_hits = self.registry.search(query, limit=10)
            chosen = self._pick_unique(
                [h for h in global_hits if not h.can_verify_flags], used
            )
            if chosen is not None:
                return chosen
        fallback_ids = ("FOR-002", "ORC-018", "NET-002", "REV-019")
        for fid in fallback_ids:
            prof = self.registry.get(fid)
            if prof and prof.specialist_id not in used:
                return prof
        return self._select_primary(division, "", used)

    def _select_math_specialist(
        self,
        division: str,
        keywords: str,
        used: set[str],
    ) -> SpecialistProfile | None:
        toks = set(keywords.lower().replace("-", " ").replace("_", " ").split())
        needs_math = division in _MATH_HEAVY_DIVISIONS or bool(toks & _MATH_KEYWORDS)
        if not needs_math:
            return None
        if division == "cryptography":
            order = ("CRY-008", "CRY-021", "CRY-020", "MSC-003")
        elif division == "binary_analysis_pwn":
            order = ("MSC-010", "PWN-008", "PWN-014", "MSC-003")
        elif division == "reverse_engineering":
            order = ("REV-013", "CRY-021", "MSC-015", "MSC-003")
        else:
            order = ("MSC-003", "MSC-007", "MSC-010", "CRY-008")
        for sid in order:
            prof = self.registry.get(sid)
            if prof and prof.specialist_id not in used:
                return prof
        return None

    def _select_verifier(
        self,
        division: str,
        used: set[str],
        proposer_ids: set[str],
    ) -> SpecialistProfile:
        preferred = _VERIFIER_BY_DIVISION.get(division, ("ORC-016", "ORC-008"))
        for sid in preferred:
            prof = self.registry.get(sid)
            if (
                prof
                and prof.can_verify_flags
                and prof.specialist_id not in used
                and prof.specialist_id not in proposer_ids
            ):
                return prof
        for prof in self.registry.list_verifiers():
            if prof.specialist_id not in used and prof.specialist_id not in proposer_ids:
                return prof
        raise RuntimeError(
            "Unable to select an independent verifier distinct from proposers"
        )

    def _to_member(self, role: str, prof: SpecialistProfile, reason: str) -> TeamMember:
        return TeamMember(
            role=role,
            specialist_id=prof.specialist_id,
            division=prof.division,
            name=prof.name,
            specialization=prof.specialization,
            can_verify_flags=prof.can_verify_flags,
            reason=reason,
        )

    def build_team(
        self,
        challenge_id: str,
        primary_category: str,
        secondary_categories: list[str] | None = None,
        artifacts: list[str] | None = None,
        hint_keywords: list[str] | None = None,
        operating_profile: OperatingProfile | str = OperatingProfile.BALANCED,
        proposer_ids: list[str] | None = None,
        include_educational: bool = True,
        max_team_size: int = 9,
    ) -> SpecialistTeam:
        """Assemble a 5–9 specialist team tailored to the challenge profile."""
        size_cap = max(5, min(9, int(max_team_size)))
        profile_val = (
            operating_profile.value
            if isinstance(operating_profile, OperatingProfile)
            else str(operating_profile).upper()
        )
        primary_div = _normalize_division(primary_category)
        secondary_list = [c for c in (secondary_categories or []) if c]
        proposers = {p.upper() for p in (proposer_ids or []) if p}
        kw_parts = list(hint_keywords or []) + _extract_format_hints(artifacts) + secondary_list
        keywords = " ".join(kw_parts)

        used: set[str] = set()
        members: list[TeamMember] = []

        def _add(role: str, prof: SpecialistProfile, reason: str) -> None:
            used.add(prof.specialist_id)
            members.append(self._to_member(role, prof, reason))

        # 1. Coordinator
        coord = self.registry.require("ORC-001")
        _add("coordinator", coord, "Owns 11-step workflow, DAG state, and team alignment")

        # 2. Primary Category Specialist
        primary = self._select_primary(primary_div, keywords, used | proposers)
        _add("primary_specialist", primary, f"Best match for primary category {primary_category}")

        # 3. Artifact Analyst
        artifact_spec = self._select_artifact_analyst(primary_div, artifacts, used)
        _add("artifact_analyst", artifact_spec, "Matches declared artifact formats and signatures")

        # 4. Independent Verifier (reserved early so team size <= 9 never drops it)
        verifier = self._select_verifier(primary_div, used, proposers)
        used.add(verifier.specialist_id)
        verifier_member = self._to_member(
            "independent_verifier",
            verifier,
            f"Independent verification authority for {primary_div} (distinct from proposers)",
        )

        # Reserve one slot for independent verifier.
        def _slots_left() -> int:
            return size_cap - len(members) - 1

        # 5. Alternative-Hypothesis Reviewer
        if _slots_left() > 0:
            alt = self.registry.require("ORC-007")
            if alt.specialist_id not in used:
                _add(
                    "alternative_hypothesis_reviewer",
                    alt,
                    "Prevents confirmation bias and audits competing explanations",
                )

        # 6. Technical Researcher (prefer secondary category lead or complementary specialist)
        if _slots_left() > 0:
            tech_prof: SpecialistProfile | None = None
            if secondary_list:
                sec_div = _normalize_division(secondary_list[0])
                tech_prof = self._pick_unique(
                    self.registry.search(keywords, division=sec_div, limit=6)
                    + self.registry.list_by_division(sec_div),
                    used,
                )
            if tech_prof is None:
                tech_prof = self._pick_unique(
                    self.registry.list_by_division(primary_div), used
                )
            if tech_prof is not None:
                _add(
                    "technical_researcher",
                    tech_prof,
                    "Secondary deep specialist supporting multi-angle analysis",
                )

        # 7. Math Specialist (when math/crypto/pwn/rev applies)
        if _slots_left() > 0:
            math_prof = self._select_math_specialist(primary_div, keywords, used)
            if math_prof is not None:
                _add(
                    "math_specialist",
                    math_prof,
                    "Quantitative, algebraic, and constraint-solving support",
                )

        # 8. Tool Evidence Interpreter
        if _slots_left() > 0:
            interpreter_pref = (
                ("FOR-028", "ORC-018")
                if primary_div in {"digital_forensics", "network_packet_analysis"}
                else ("ORC-018", "PWN-010")
            )
            for iid in interpreter_pref:
                ip = self.registry.get(iid)
                if ip and ip.specialist_id not in used:
                    _add(
                        "tool_evidence_interpreter",
                        ip,
                        "Correlates raw tool outputs into deduplicated evidence records",
                    )
                    break

        # 9. Educational Explainer
        if include_educational and _slots_left() > 0:
            edu_id = "EDU-003" if profile_val == OperatingProfile.LEARNING.value else "EDU-001"
            edu_prof = self.registry.require(edu_id)
            if edu_prof.specialist_id not in used:
                _add(
                    "educational_explainer",
                    edu_prof,
                    "Produces progressive hints, defensive context, or verified writeup",
                )

        # Guarantee minimum team size of 5 even for unusual profiles/caps.
        while len(members) + 1 < 5:
            extra = self._pick_unique(
                [p for p in self.registry.all() if not p.can_verify_flags], used
            )
            if extra is None:
                break
            _add("supporting_specialist", extra, "Fills minimum 5-specialist quorum")

        members.append(verifier_member)

        return SpecialistTeam(
            challenge_id=challenge_id,
            primary_category=primary_category,
            primary_division=primary_div,
            secondary_categories=secondary_list,
            members=members,
            max_concurrent_agents=self.max_concurrent_agents,
            registered_pool_size=len(self.registry),
            verifier_id=verifier.specialist_id,
            proposer_ids=sorted(proposers),
            operating_profile=profile_val,
        )

    def reassign_team(
        self,
        team: SpecialistTeam,
        new_primary_category: str | None = None,
        new_evidence: EvidenceRecord | None = None,
        reason: str = "",
        proposer_ids: list[str] | None = None,
        hint_keywords: list[str] | None = None,
        artifacts: list[str] | None = None,
    ) -> SpecialistTeam:
        """Dynamically rebalance a live team when new evidence changes the domain."""
        updated_category = new_primary_category or team.primary_category
        new_div = _normalize_division(updated_category)
        evidence_keywords: list[str] = list(hint_keywords or [])
        evidence_artifacts: list[str] = list(artifacts or [])
        if new_evidence is not None:
            evidence_keywords.append(new_evidence.kind)
            evidence_keywords.extend(new_evidence.summary.split()[:12])
            if new_evidence.artifact_or_url:
                evidence_artifacts.append(new_evidence.artifact_or_url)

        merged_secondary = list(team.secondary_categories)
        if team.primary_category != updated_category and team.primary_category not in merged_secondary:
            merged_secondary.insert(0, team.primary_category)
        merged_proposers = sorted(set(team.proposer_ids) | set(proposer_ids or []))

        previous_ids = team.member_ids()
        rebuilt = self.build_team(
            challenge_id=team.challenge_id,
            primary_category=updated_category,
            secondary_categories=merged_secondary[:3],
            artifacts=evidence_artifacts,
            hint_keywords=evidence_keywords,
            operating_profile=team.operating_profile,
            proposer_ids=merged_proposers,
            include_educational=True,
            max_team_size=max(5, min(9, len(team.members))),
        )
        added = [sid for sid in rebuilt.member_ids() if sid not in previous_ids]
        removed = [sid for sid in previous_ids if sid not in rebuilt.member_ids()]
        history = list(team.reassignment_history)
        history.append(
            {
                "revision": team.revision + 1,
                "from_category": team.primary_category,
                "to_category": updated_category,
                "from_division": team.primary_division,
                "to_division": new_div,
                "evidence_id": new_evidence.evidence_id if new_evidence else "",
                "reason": reason or "Evidence-triggered specialist reassignment",
                "added_specialists": added,
                "removed_specialists": removed,
            }
        )
        rebuilt.revision = team.revision + 1
        rebuilt.reassignment_history = history
        return rebuilt


__all__ = ["DynamicTeamSelector", "SpecialistTeam", "TeamMember"]
