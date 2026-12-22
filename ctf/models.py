#!/usr/bin/env python3
"""
STRIX CTF Intelligence Node — Canonical Data Models, Specialists, Scope & Budgets
(`$STRIX_HOME/ctf/models.py`).

Completely independent from enterprise VAPT registries (`AG-01`..`AG-16`) and VAPT storage.
"""
from __future__ import annotations

import datetime
import json
import os
import urllib.parse
import uuid
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

STRIX_DIR = Path(os.environ.get("STRIX_HOME") or Path(__file__).resolve().parent.parent if (Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox")) else (os.environ.get("STRIX_HOME") or Path(__file__).resolve().parent))
CTF_PROJECTS_ROOT = STRIX_DIR / "ctf_projects"
CTF_CONFIG_FILE = CTF_PROJECTS_ROOT / "ctf_config.json"

# 11 Canonical CTF Challenge Categories (Section 3)
CTF_CATEGORIES: tuple[str, ...] = (
    "web_exploitation",
    "cryptography",
    "digital_forensics",
    "reverse_engineering",
    "binary_exploitation",
    "linux_system",
    "network_analysis",
    "steganography",
    "osint",
    "programming_algorithmic",
    "miscellaneous",
)

# Learning modes, investigation profiles, difficulties & Web CTF ontology (Phase 4.9.2 Advanced Upgrade)
LEARNING_MODES: tuple[str, ...] = ("guided", "practice", "analysis")
INVESTIGATION_PROFILES: dict[str, dict[str, Any]] = {
    "quick": {"max_time_sec": 25.0, "max_tool_calls": 14, "max_http_requests": 12, "max_hypotheses": 6, "max_rounds": 2, "deep_lsb": False},
    "standard": {"max_time_sec": 60.0, "max_tool_calls": 25, "max_http_requests": 56, "max_hypotheses": 12, "max_rounds": 4, "deep_lsb": True},
    "deep": {"max_time_sec": 120.0, "max_tool_calls": 48, "max_http_requests": 84, "max_hypotheses": 20, "max_rounds": 6, "deep_lsb": True},
}
DIFFICULTY_LEVELS: tuple[str, ...] = ("Beginner", "Intermediate", "Advanced", "Expert", "Insane", "Titan")

WEB_SECURITY_DOMAINS: tuple[str, ...] = (
    "injection",
    "authentication",
    "authorization",
    "session_management",
    "business_logic",
    "browser_security",
    "file_processing",
    "http_behavior",
    "rest_api",
    "graphql",
    "jwt",
    "federated_identity",
    "websockets",
    "race_conditions",
    "cache_behavior",
    "information_disclosure",
    "security_misconfiguration",
    "cryptographic_weakness",
    "cloud_emulation",
    "ai_security",
    "multi_stage_web",
)

# Explicit runtime capability tier per declared CTF category (Phase 4.9 Enhanced CTF Student Edition)
CTF_CATEGORY_SUPPORT_TIERS: dict[str, str] = {
    "web_exploitation": "supported_automated",
    "cryptography": "supported_automated",
    "digital_forensics": "supported_automated",
    "reverse_engineering": "supported_automated",
    "network_analysis": "supported_automated",
    "steganography": "supported_automated",
    "binary_exploitation": "supported_static_triage_and_cyclic",
    "linux_system": "supported_static_triage",
    "osint": "supported_metadata_intel",
    "programming_algorithmic": "supported_decoder_and_playbook",
    "miscellaneous": "supported_automated",
}

DEFAULT_CTF_FLAG_FORMATS: list[str] = [
    r"flag\{[^}\r\n]{3,128}\}",
    r"CTF\{[^}\r\n]{3,128}\}",
    r"FLAG\{[^}\r\n]{3,128}\}",
    r"picoCTF\{[^}\r\n]{3,128}\}",
    r"HTB\{[^}\r\n]{3,128}\}",
    r"THM\{[^}\r\n]{3,128}\}",
    r"DUCTF\{[^}\r\n]{3,128}\}",
    r"CSAW\{[^}\r\n]{3,128}\}",
    r"UIUCTF\{[^}\r\n]{3,128}\}",
    r"SECCON\{[^}\r\n]{3,128}\}",
]

# Explicit Flag Validation States (Section 7)
FLAG_STATES: tuple[str, ...] = (
    "CANDIDATE",
    "UNDER_VALIDATION",
    "VALID",
    "INVALID",
    "INCONCLUSIVE",
)

# 12-Step Autonomous Challenge Lifecycle Stages (Section 5)
CTF_STAGES: tuple[str, ...] = (
    "RECEIVED",
    "CLASSIFIED",
    "MATERIALS_INSPECTED",
    "CLUES_MAPPED",
    "HYPOTHESES_GENERATED",
    "TOOLS_SELECTED",
    "EXECUTING_ANALYSIS",
    "CORRELATING",
    "FOLLOWUP_INVESTIGATION",
    "CANDIDATES_DETECTED",
    "VALIDATING_FLAGS",
    "COMPLETED",
    "FAILED",
    "BUDGET_EXHAUSTED",
    "BLOCKED_AUTH",
)

# Dedicated CTF Specialist Roles — strictly separate from VAPT AG-01..AG-16 (Section 6)
CTF_SPECIALISTS: dict[str, dict[str, Any]] = {
    "CTF-00": {
        "specialist_id": "CTF-00",
        "name": "CTF-Coordinator",
        "categories": list(CTF_CATEGORIES),
        "description": "Classifies challenges, manages strategy revision, enforces scope/budgets, and dispatches CTF specialists.",
    },
    "CTF-01": {
        "specialist_id": "CTF-01",
        "name": "Web-Challenge-Analyst",
        "categories": ["web_exploitation"],
        "description": "Analyzes authorized local/CTF web endpoints, headers, cookies, robots.txt, HTML/JS artifacts, and API responses.",
    },
    "CTF-02": {
        "specialist_id": "CTF-02",
        "name": "Cryptography-Analyst",
        "categories": ["cryptography"],
        "description": "Analyzes encodings, classical ciphers, XOR, RSA parameters, hashes, and multi-stage cryptographic transforms.",
    },
    "CTF-03": {
        "specialist_id": "CTF-03",
        "name": "Forensics-Analyst",
        "categories": ["digital_forensics"],
        "description": "Analyzes file signatures, metadata, appended EOF payloads, embedded archives, logs, and disk/memory artifacts.",
    },
    "CTF-04": {
        "specialist_id": "CTF-04",
        "name": "Reverse-Engineering-Analyst",
        "categories": ["reverse_engineering"],
        "description": "Performs safe static ELF/PE/script disassembly, symbol inspection, string/XOR deobfuscation, and logic recovery.",
    },
    "CTF-05": {
        "specialist_id": "CTF-05",
        "name": "Binary-Analysis-Specialist",
        "categories": ["binary_exploitation"],
        "description": "Profiles binary security mitigations (NX/PIE/Canary/RELRO), unsafe calls, and static control-flow surfaces.",
    },
    "CTF-06": {
        "specialist_id": "CTF-06",
        "name": "Linux-System-Analyst",
        "categories": ["linux_system"],
        "description": "Analyzes supplied Linux config/script/permission/log challenge artifacts within authorized sandbox bounds.",
    },
    "CTF-07": {
        "specialist_id": "CTF-07",
        "name": "Network-Analysis-Specialist",
        "categories": ["network_analysis"],
        "description": "Analyzes PCAP/PCAPNG captures using tshark for protocol streams, DNS/HTTP payloads, and exfiltrated data.",
    },
    "CTF-08": {
        "specialist_id": "CTF-08",
        "name": "Steganography-Analyst",
        "categories": ["steganography"],
        "description": "Inspects image/audio metadata, PNG/JPEG chunks, trailing EOF data, and RGB LSB bitstreams.",
    },
    "CTF-09": {
        "specialist_id": "CTF-09",
        "name": "OSINT-Analyst",
        "categories": ["osint"],
        "description": "Correlates clues strictly from challenge-supplied or explicitly authorized OSINT materials.",
    },
    "CTF-10": {
        "specialist_id": "CTF-10",
        "name": "Programming-Algorithm-Analyst",
        "categories": ["programming_algorithmic", "miscellaneous"],
        "description": "Solves algorithmic/encoding/scripting puzzles and miscellaneous multi-step CTF challenges.",
    },
    "CTF-11": {
        "specialist_id": "CTF-11",
        "name": "Flag-Verification-Specialist",
        "categories": list(CTF_CATEGORIES),
        "description": "Validates candidate flags, eliminates misleading/decoy flag-like strings, and checks authorized submission endpoints.",
    },
}

CATEGORY_TO_SPECIALIST: dict[str, str] = {
    "web_exploitation": "CTF-01",
    "cryptography": "CTF-02",
    "digital_forensics": "CTF-03",
    "reverse_engineering": "CTF-04",
    "binary_exploitation": "CTF-05",
    "linux_system": "CTF-06",
    "network_analysis": "CTF-07",
    "steganography": "CTF-08",
    "osint": "CTF-09",
    "programming_algorithmic": "CTF-10",
    "miscellaneous": "CTF-10",
}


def utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def new_ctf_id(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8].upper()}"


def is_ctf_mode_enabled() -> bool:
    """
    In STRIX Phase 4.9 (CTF Student Edition), CTF mode is enabled by default so
    students can run `strix-ctf solve` immediately while preserving isolated
    `ctf_projects/` storage. Set `STRIX_CTF_MODE=0` or run `strix-ctf mode --disable`
    to disable explicitly.
    """
    env_v = os.environ.get("STRIX_CTF_MODE", "").strip().lower()
    if env_v in ("1", "true", "yes", "on"):
        return True
    if env_v in ("0", "false", "no", "off"):
        return False
    if CTF_CONFIG_FILE.is_file():
        try:
            cfg = json.loads(CTF_CONFIG_FILE.read_text(encoding="utf-8"))
            if "enabled" in cfg:
                return bool(cfg.get("enabled", True))
        except Exception:
            return True
    return True


def set_ctf_mode_enabled(enabled: bool) -> dict[str, Any]:
    CTF_PROJECTS_ROOT.mkdir(parents=True, exist_ok=True)
    cfg: dict[str, Any] = {}
    if CTF_CONFIG_FILE.is_file():
        try:
            cfg = json.loads(CTF_CONFIG_FILE.read_text(encoding="utf-8"))
        except Exception:
            cfg = {}
    cfg["enabled"] = bool(enabled)
    cfg["updated_at"] = utc_now()
    CTF_CONFIG_FILE.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    return cfg


@dataclass
class CTFBudget:
    max_time_sec: float = 90.0
    max_tool_calls: int = 25
    max_http_requests: int = 25
    max_hypotheses: int = 12
    max_rounds: int = 3
    max_output_bytes: int = 65536

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass
class CTFScopePolicy:
    authorized: bool = True
    authorization_ref: str = "AUTHORIZED-CTF-PRACTICE"
    competition_name: str = "local_practice"
    allowed_origins: list[str] = field(default_factory=list)
    allow_network: bool = False
    allow_sandbox_binary_exec: bool = False
    validation_endpoint: str = ""
    session_cookie: str = ""  # Optional per-workspace anonymous cookie (in-memory only; redacted from disk/reports)

    def is_url_authorized(self, url: str) -> tuple[bool, str]:
        if not self.authorized:
            return False, "challenge_not_authorized"
        if not self.allow_network:
            return False, "network_disabled_for_challenge"
        p = urllib.parse.urlparse(url)
        if p.scheme not in ("http", "https") or not p.netloc:
            return False, "invalid_url"
        origin = f"{p.scheme}://{p.netloc}".lower()
        allowed_norm = {
            f"{urllib.parse.urlparse(o).scheme}://{urllib.parse.urlparse(o).netloc}".lower()
            for o in self.allowed_origins
            if o
        }
        if origin not in allowed_norm:
            return False, f"origin_out_of_ctf_scope:{origin}"
        return True, "authorized"

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        # Never persist raw session cookie values to JSON/SQLite/reports
        if d.get("session_cookie"):
            d["session_cookie"] = "[REDACTED_IN_MEMORY_ONLY]"
        return d


@dataclass
class CTFChallengeSpec:
    title: str
    description: str = ""
    project_id: str = "CTF-DEFAULT"
    challenge_id: str = field(default_factory=lambda: new_ctf_id("CHAL"))
    artifact_paths: list[str] = field(default_factory=list)
    target_url: str = ""
    flag_formats: list[str] = field(default_factory=lambda: list(DEFAULT_CTF_FLAG_FORMATS))
    category_hint: str = ""
    scope: CTFScopePolicy = field(default_factory=CTFScopePolicy)
    budget: CTFBudget = field(default_factory=CTFBudget)
    validation_callback: Any | None = None  # Optional in-process authorized checker callable(candidate_val) -> bool
    expected_flag_sha256: str = ""  # Optional blind SHA-256 hash oracle (zero plaintext flag in spec!)
    deep_artifact_analysis: bool = True  # Phase 4.8/4.8.1 Kaitai-informed deterministic artifact comprehension
    learning_mode: str = "guided"  # guided | practice | analysis
    investigation_profile: str = "standard"  # quick | standard | deep
    difficulty_hint: str = ""  # Optional Beginner..Titan hint
    multi_stage_expected: bool = False  # True when challenge requires dependent multi-step correlation
    ai_assist: bool = False  # Opt-in closed-loop multi-turn LLM specialist reasoning
    ai_profile: str = "BALANCED"  # FAST | BALANCED | DEEP | COMPETITION | LEARNING
    ai_max_turns: int = 3  # Bounded LLM reasoning turns (1..3)

    def to_serializable(self) -> dict[str, Any]:
        d = {
            "challenge_id": self.challenge_id,
            "project_id": self.project_id,
            "title": self.title,
            "description": self.description,
            "artifact_paths": list(self.artifact_paths),
            "target_url": self.target_url,
            "flag_formats": list(self.flag_formats),
            "category_hint": self.category_hint,
            "scope": self.scope.to_dict(),
            "budget": self.budget.to_dict(),
            "has_validation_callback": callable(self.validation_callback),
            "has_blind_sha256_oracle": bool(self.expected_flag_sha256),
            "deep_artifact_analysis": bool(self.deep_artifact_analysis),
            "learning_mode": self.learning_mode,
            "investigation_profile": self.investigation_profile,
            "difficulty_hint": self.difficulty_hint,
            "multi_stage_expected": bool(self.multi_stage_expected),
            "ai_assist": bool(self.ai_assist),
            "ai_profile": str(self.ai_profile or "BALANCED"),
            "ai_max_turns": int(self.ai_max_turns),
        }
        return d
