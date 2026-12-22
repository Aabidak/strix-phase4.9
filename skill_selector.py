#!/usr/bin/env python3
"""
Strix Automatic Target, Intent & Skill Selector (~/.strix/skill_selector.py)

Analyzes target(s) (URL, domain, IP, API spec, or local codebase) + user instruction
against ALL skills in ~/.strix/skills/ and built-in Strix skills, then selects:
  1. The optimal 5–7 Root Agent skills (--skills)
  2. The recommended specialist subagent skills for Phase-4 parallel testing
  3. The best execution methodology (Apex Threat Model vs. Full-Spectrum VAPT)
  4. A merged instruction file preserving the user's exact goal at the top
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

HOME = Path.home()


def _resolve_selector_strix_dir() -> Path:
    repo_root = Path(__file__).resolve().parent
    for env_key in ("STRIX_CTF_HOME", "STRIX_HOME"):
        raw = os.environ.get(env_key, "").strip()
        if raw and "/.strix" not in raw.replace("\\", "/") and not raw.rstrip("/").endswith(".strix") and "strix-portable" not in raw:
            return Path(raw).expanduser().resolve()
    if os.environ.get("STRIX_CTF_MODE", "1").strip() == "1":
        return repo_root
    return HOME / ".strix"


STRIX_DIR = _resolve_selector_strix_dir()
DEFAULT_SKILLS_DIR = STRIX_DIR / "skills"
REGISTRY_PATH = STRIX_DIR / "skill-registry" / "registry.json"
VAPT_METHODOLOGY = STRIX_DIR / "prompts" / "default_full_vapt_methodology.txt"
THREAT_MODEL_METHODOLOGY = STRIX_DIR / "prompts" / "advanced_threat_model_methodology.txt"
BUG_BOUNTY_METHODOLOGY = STRIX_DIR / "prompts" / "bug_bounty_hunting_methodology.txt"

SPECIALIST_AGENTS = (
    "Recon Agent",
    "Application Agent",
    "Identity Agent",
    "API Agent",
    "Offensive Agent",
    "Research Agent",
    "Attack-Path Agent",
    "Infrastructure Agent",
    "Risk Agent",
    "Reporting Agent",
    "Evidence Collection Agent",
)


def _load_registry_index() -> dict[str, dict]:
    if not REGISTRY_PATH.is_file():
        return {}
    try:
        data = json.loads(REGISTRY_PATH.read_text(encoding="utf-8", errors="ignore"))
        return {s["skill_id"]: s for s in data.get("skills", []) if isinstance(s, dict) and s.get("skill_id")}
    except Exception:
        return {}

# Non-skill documentation files excluded from executable skill counts
EXCLUDED_NON_SKILL_DOCS = frozenset({"readme.md", "readme", "index.md", "license.md"})

# Exact 77 executable built-in skills bundled inside strix.real (1.4.2), excluding README.md
BUILTIN_SKILL_REL_PATHS = frozenset({
    "analysis/counterevidence", "analysis/fix_verification", "analysis/severity_calibration",
    "analysis/source_aware_discovery", "cloud/aws", "cloud/azure", "cloud/gcp", "cloud/kubernetes",
    "coordination/root_agent", "coordination/source_aware_whitebox", "custom/api_spec_testing",
    "custom/dependency_cve_scanning", "custom/npx_confusion", "custom/source_aware_sast",
    "frameworks/django", "frameworks/fastapi", "frameworks/nestjs", "frameworks/nextjs",
    "frameworks/springboot", "protocols/graphql", "protocols/oauth", "reconnaissance/asset_discovery",
    "reconnaissance/infrastructure_lifecycle", "scan_modes/deep", "scan_modes/diff", "scan_modes/quick",
    "scan_modes/standard", "technologies/active_directory", "technologies/auth0",
    "technologies/electron_desktop_apps", "technologies/firebase", "technologies/grafana_prometheus",
    "technologies/llm_applications", "technologies/supabase", "tooling/agent_browser", "tooling/ffuf",
    "tooling/httpx", "tooling/hurl", "tooling/hypothesis", "tooling/katana", "tooling/naabu",
    "tooling/nmap", "tooling/nuclei", "tooling/opengrep", "tooling/python", "tooling/sqlmap",
    "tooling/subfinder", "vulnerabilities/agentic_system_security", "vulnerabilities/argument_injection",
    "vulnerabilities/authentication_jwt", "vulnerabilities/broken_function_level_authorization",
    "vulnerabilities/browser_security", "vulnerabilities/business_logic", "vulnerabilities/csrf",
    "vulnerabilities/header_injection", "vulnerabilities/http_request_smuggling", "vulnerabilities/idor",
    "vulnerabilities/information_disclosure", "vulnerabilities/insecure_deserialization",
    "vulnerabilities/insecure_file_uploads", "vulnerabilities/llm_prompt_injection",
    "vulnerabilities/mass_assignment", "vulnerabilities/nosql_injection", "vulnerabilities/open_redirect",
    "vulnerabilities/path_traversal_lfi_rfi", "vulnerabilities/prototype_pollution",
    "vulnerabilities/query_language_injection", "vulnerabilities/race_conditions", "vulnerabilities/rce",
    "vulnerabilities/semantic_confusion", "vulnerabilities/sql_injection", "vulnerabilities/ssrf",
    "vulnerabilities/ssti", "vulnerabilities/subdomain_takeover", "vulnerabilities/weak_password_detection",
    "vulnerabilities/xss", "vulnerabilities/xxe",
})

BUILTIN_SKILLS = {p.split("/")[-1] for p in BUILTIN_SKILL_REL_PATHS}
_BUILTIN_STEM_TO_REL = {p.split("/")[-1]: p for p in BUILTIN_SKILL_REL_PATHS}

# Native strix.real (v1.8.0) partitions the 77 bundled built-in skills into:
#   - 10 internal runner-injected skills under _INTERNAL_SKILL_CATEGORIES ('analysis', 'coordination', 'scan_modes')
#     loaded automatically by strix.agents.prompt._resolve_skills() (rejected by --skills / create_agent / load_skill).
#   - 67 user-selectable built-in skills accepted by --skills, create_agent, and load_skill.
BUILTIN_INTERNAL_SKILL_CATEGORIES = frozenset({"analysis", "coordination", "scan_modes"})
BUILTIN_INTERNAL_SKILL_REL_PATHS = frozenset(
    p for p in BUILTIN_SKILL_REL_PATHS if p.split("/", 1)[0] in BUILTIN_INTERNAL_SKILL_CATEGORIES
)
BUILTIN_INTERNAL_SKILLS = frozenset(p.split("/")[-1] for p in BUILTIN_INTERNAL_SKILL_REL_PATHS)
BUILTIN_SCAN_MODE_SKILLS = frozenset(
    p.split("/")[-1] for p in BUILTIN_INTERNAL_SKILL_REL_PATHS if p.startswith("scan_modes/")
)
BUILTIN_ANALYSIS_SKILLS = frozenset(
    p.split("/")[-1] for p in BUILTIN_INTERNAL_SKILL_REL_PATHS if p.startswith("analysis/")
)
BUILTIN_COORDINATION_SKILLS = frozenset(
    p.split("/")[-1] for p in BUILTIN_INTERNAL_SKILL_REL_PATHS if p.startswith("coordination/")
)
BUILTIN_USER_SELECTABLE_SKILL_REL_PATHS = BUILTIN_SKILL_REL_PATHS - BUILTIN_INTERNAL_SKILL_REL_PATHS
BUILTIN_USER_SELECTABLE_SKILLS = frozenset(p.split("/")[-1] for p in BUILTIN_USER_SELECTABLE_SKILL_REL_PATHS)


def get_builtin_skill_inventory() -> dict[str, Any]:
    """Return canonical breakdown reconciling all 77 bundled vs 67 user-selectable native skills."""
    return {
        "total_bundled_builtin_skills": len(BUILTIN_SKILLS),
        "user_selectable_builtin_skills": len(BUILTIN_USER_SELECTABLE_SKILLS),
        "internal_runner_injected_skills": len(BUILTIN_INTERNAL_SKILLS),
        "internal_categories": sorted(BUILTIN_INTERNAL_SKILL_CATEGORIES),
        "scan_mode_skills": sorted(BUILTIN_SCAN_MODE_SKILLS),
        "analysis_skills": sorted(BUILTIN_ANALYSIS_SKILLS),
        "coordination_skills": sorted(BUILTIN_COORDINATION_SKILLS),
        "user_selectable_slugs": sorted(BUILTIN_USER_SELECTABLE_SKILLS),
        "internal_slugs": sorted(BUILTIN_INTERNAL_SKILLS),
        "all_bundled_slugs": sorted(BUILTIN_SKILLS),
    }


def lookup_skill_multiplier(skill_id: str, skill_multipliers: dict[str, float] | None) -> float:
    """Resolve Layer C skill prior multiplier [0.75, 1.30] across full, stem, and sanitized key forms."""
    if not skill_id or not skill_multipliers:
        return 1.0
    s = str(skill_id).strip()
    leaf = s.split("/")[-1]
    san_slash = re.sub(r"[^a-zA-Z0-9_./:-]+", "_", s)[:64]
    san_noslash = re.sub(r"[^a-zA-Z0-9_:-]+", "_", s)[:64]
    leaf_san = re.sub(r"[^a-zA-Z0-9_:-]+", "_", leaf)[:64]
    rel_builtin = _BUILTIN_STEM_TO_REL.get(leaf, "")
    candidates = (
        s,
        s.lower(),
        san_slash,
        san_slash.lower(),
        san_noslash,
        san_noslash.lower(),
        leaf,
        leaf.lower(),
        leaf_san,
        leaf_san.lower(),
        rel_builtin,
    )
    import math as _math
    for cand in candidates:
        if cand and cand in skill_multipliers:
            raw_v = skill_multipliers[cand]
            if isinstance(raw_v, bool):
                return 1.0
            try:
                val = float(raw_v)
                if not _math.isfinite(val):
                    return 1.0
                return round(max(0.70, min(1.35, val)), 3)
            except (TypeError, ValueError):
                return 1.0
    return 1.0


def load_skill_prior_multipliers(
    tech_stack: list[str] | set[str] | tuple[str, ...] | None = None,
    *,
    memory_path: Path | str | None = None,
) -> dict[str, float]:
    """
    Load Layer C `skill_multipliers` for skill ranking, strictly skipping production memory
    when `STRIX_TEST_MODE=1` or `STRIX_TEST_ISOLATION=1` unless `STRIX_GLOBAL_MEMORY_PATH`
    or explicit `memory_path` is set.
    """
    explicit_mem = str(memory_path).strip() if memory_path is not None else os.environ.get("STRIX_GLOBAL_MEMORY_PATH", "").strip()
    if os.environ.get("STRIX_DISABLE_GLOBAL_LEARNING", "").strip().lower() in ("1", "true", "yes") and memory_path is None:
        return {}
    if not explicit_mem and (
        os.environ.get("STRIX_TEST_MODE", "").strip() == "1"
        or os.environ.get("STRIX_TEST_ISOLATION", "").strip() == "1"
    ):
        return {}
    try:
        if str(STRIX_DIR) not in sys.path:
            sys.path.insert(0, str(STRIX_DIR))
        from nexus.memory import ThreeLayerMemory

        tech_list = sorted({str(t).strip() for t in (tech_stack or []) if str(t).strip()}) or None
        priors = ThreeLayerMemory.get_historical_priors(
            tech_stack=tech_list,
            memory_path=explicit_mem or None,
        )
        raw_mults = priors.get("skill_multipliers") or {}
        if not isinstance(raw_mults, dict):
            return {}
        import math as _math
        return {
            str(k): round(max(0.70, min(1.35, float(v))), 3)
            for k, v in raw_mults.items()
            if isinstance(v, (int, float)) and not isinstance(v, bool) and _math.isfinite(float(v))
        }
    except Exception:
        return {}


def discover_custom_skills(skills_dir: Path) -> dict[str, dict]:
    """Scan ~/.strix/skills/<cat>/<name>.md, merge registry metadata, and exclude disabled/non-skill docs."""
    catalog: dict[str, dict] = {}
    if not skills_dir.is_dir():
        return catalog
    reg_idx = _load_registry_index()
    for md in sorted(skills_dir.rglob("*.md")):
        if md.name.lower() in EXCLUDED_NON_SKILL_DOCS:
            continue
        try:
            rel = md.relative_to(skills_dir)
            if len(rel.parts) < 2:
                continue
            cat = rel.parts[0]
            stem = md.stem
            skill_id = f"{cat}/{stem}"
            reg_rec = reg_idx.get(skill_id, {})
            if reg_rec and reg_rec.get("enabled") is False:
                continue
            text = md.read_text(encoding="utf-8", errors="ignore")[:2500]
            name = stem
            desc = ""
            if text.startswith("---"):
                parts = text.split("---", 2)
                if len(parts) >= 3:
                    fm = parts[1]
                    m_name = re.search(r"(?m)^name:\s*(.+)$", fm)
                    m_desc = re.search(r"(?m)^description:\s*(.+)$", fm)
                    if m_name:
                        name = m_name.group(1).strip().strip("'\"")
                    if m_desc:
                        desc = m_desc.group(1).strip().strip("'\"")
            triggers = reg_rec.get("trigger_conditions") or []
            agent = reg_rec.get("associated_agent") or "Application Agent"
            catalog[skill_id] = {
                "id": skill_id,
                "name": name,
                "category": cat,
                "description": desc,
                "agent": agent,
                "triggers": triggers,
                "source_repo": reg_rec.get("repository", "PROJECT STRIX"),
                "search_blob": f"{cat} {name} {stem} {desc} {' '.join(triggers)} {agent}".lower(),
            }
        except OSError:
            continue
    return catalog


def analyze_targets(targets: list[str]) -> set[str]:
    signals: set[str] = set()
    for t in targets:
        raw = t.strip()
        if not raw:
            continue
        low = raw.lower()
        p = Path(raw).expanduser()
        if p.exists():
            if p.is_file():
                if low.endswith((".apk", ".ipa", ".aab", ".dex")):
                    signals.add("mobile")
                elif low.endswith((".json", ".yaml", ".yml")) and any(k in low for k in ("openapi", "swagger", "postman", "api")):
                    signals.update({"api", "api_spec", "web"})
                else:
                    signals.add("code_repo")
            elif p.is_dir():
                signals.add("code_repo")
                # Lightweight top-level & manifest tech detection (<15ms)
                try:
                    entries = {e.name.lower() for e in p.iterdir()}
                except OSError:
                    entries = set()
                if "dockerfile" in entries or any("docker-compose" in e for e in entries):
                    signals.add("cloud_k8s")
                if any(e in entries for e in ("k8s", "kubernetes", "helm", "charts", "terraform", "infra")):
                    signals.add("cloud_k8s")
                if any(e.endswith(".tf") for e in entries):
                    signals.add("cloud_k8s")
                if ".github" in entries or ".gitlab-ci.yml" in entries:
                    signals.add("cicd")
                if (
                    "androidmanifest.xml" in entries
                    or "android" in entries
                    or "ios" in entries
                    or "pubspec.yaml" in entries
                    or "payload" in entries
                    or any(e.endswith((".apk", ".ipa", ".aab")) for e in entries)
                    or any(k in entries for k in ("apktool_out", "jadx_out", "jadx_output", "decoded_apk", "extracted_apk", "libapp_strings.txt"))
                ):
                    signals.add("mobile")

                # Inspect small manifests for exact frameworks
                for mf in ("package.json", "requirements.txt", "pyproject.toml", "go.mod", "pom.xml"):
                    mp = p / mf
                    if mp.is_file():
                        try:
                            blob = mp.read_text(encoding="utf-8", errors="ignore")[:20000].lower()
                        except OSError:
                            continue
                        if "next" in blob:
                            signals.update({"spa", "nextjs", "web"})
                        if any(k in blob for k in ("react", "vite", "vue", "angular", "svelte")):
                            signals.update({"spa", "web"})
                        if "nestjs" in blob or "@nestjs" in blob:
                            signals.update({"api", "nestjs"})
                        if "fastapi" in blob:
                            signals.update({"api", "fastapi"})
                        if "django" in blob:
                            signals.update({"web", "api", "django"})
                        if "spring-boot" in blob or "springframework" in blob:
                            signals.update({"api", "springboot"})
                        if "graphql" in blob or "apollo" in blob:
                            signals.update({"api", "graphql"})
                        if "supabase" in blob:
                            signals.update({"api", "supabase", "auth"})
                        if "firebase" in blob:
                            signals.update({"api", "firebase", "auth"})
                        if "auth0" in blob:
                            signals.update({"auth", "auth0"})
                        if "electron" in blob:
                            signals.add("electron")
                        if any(k in blob for k in ("openai", "anthropic", "langchain", "llamaindex", "langgraph", "mcp", "autogen", "crewai", "chromadb", "pinecone", "qdrant", "transformers")):
                            signals.add("ai_llm")
                        if any(k in blob for k in ("stripe", "razorpay", "paypal", "braintree", "billing", "checkout")):
                            signals.add("payment")
                        if any(k in blob for k in ("prisma", "sequelize", "sqlalchemy", "psycopg", "mongoose", "typeorm", "redis")):
                            signals.add("database")
                        if any(k in blob for k in ("socket.io", "ws", "websocket")):
                            signals.add("realtime")
            continue

        # Remote URL / domain / IP / Postman target
        if low.startswith("postman://"):
            signals.update({"api", "api_spec"})
        elif re.match(r"^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?(:\d+)?$", raw):
            signals.update({"network", "perimeter"})
        else:
            signals.add("web")
            if any(k in low for k in ("api.", "/api", "graphql", "/v1", "/v2", "swagger", "openapi")):
                signals.add("api")
            if any(k in low for k in ("app.", "portal.", "dashboard.", "admin.", "console.")):
                signals.update({"spa", "auth", "saas"})
            if any(k in low for k in ("auth.", "login.", "sso.", "oauth.", "id.")):
                signals.add("auth")
            if any(k in low for k in ("ai.", "chat.", "llm.", "agent.", "copilot.", "mcp.")):
                signals.add("ai_llm")
            if any(k in low for k in ("pay.", "billing.", "checkout.", "shop.", "store.")):
                signals.add("payment")
            if any(k in low for k in ("ws.", "wss://", "realtime.", "socket.")):
                signals.add("realtime")

    if not signals:
        signals.add("web")
    return signals


def analyze_instruction(instruction: str) -> set[str]:
    low = (instruction or "").lower()
    intents: set[str] = set()

    patterns = {
        "threat_model": r"\b(threat\s*model|stride|pasta|linddun|attack\s*tree|dfd|data\s*flow|trust\s*boundar|architecture\s*(review|security)|chokepoint|kill\s*chain)\b",
        "full_vapt": r"\b(full\s*vapt|vapt|pentest|penetration\s*test|full\s*audit|everything|all\s*methods|try\s*all|comprehensive|deep\s*scan|end[- ]to[- ]end)\b",
        "bugbounty": r"\b(bug\s*bounty|bounty|chain|chaining|high\s*impact|recon|subdomain|hunt|vrt|hackerone|bugcrowd)\b",
        "js_assets": r"\b(javascript|js\s*bundle|source\s*map|\.js\b|js\.map|webpack|chunk|jsluice)\b",
        "historical_urls": r"\b(historical|wayback|gau\b|archive\s*url|legacy\s*endpoint|hidden\s*param|arjun|paramspider)\b",
        "multi_role": r"\b(multi[- ]?role|multiple\s*(?:user\s*)?roles|admin\s+vs\s+user|role\s+matrix|rbac|tenant|cross[- ]?account)\b",
        "cache_cors": r"\b(cache|cors|cdn|origin\s*reflect|vary\s*header|cache[- ]?control|deception|poison)\b",
        "api": r"\b(api|rest|graphql|grpc|swagger|openapi|postman|bola|bfla|mass\s*assignment|endpoint|webhook)\b",
        "graphql": r"\b(graphql|gql|introspection|apollo|mutation)\b",
        "auth": r"\b(auth|login|sign[- ]?in|jwt|oauth|oidc|saml|mfa|otp|session|ato|account\s*takeover|sso|password|token|cookie)\b",
        "authz": r"\b(idor|bola|bfla|rbac|abac|tenant|multi[- ]tenant|isolation|privilege|escalation|admin|role)\b",
        "file_upload": r"\b(file\s*upload|upload|multipart|avatar\s*upload|attachment|mime|magic\s*byte)\b",
        "ssrf": r"\b(ssrf|server[- ]side\s*request|imds|169\.254|webhook\s*url|url\s*fetch|pdf\s*render)\b",
        "business_logic": r"\b(business\s*logic|workflow|state\s*machine|price\s*tamper|coupon|race\s*condition|toctou|checkout|billing|quota)\b",
        "multi_vuln": r"\b(correlat|chain|chaining|attack[- ]?path|multiple\s*(?:related\s*)?vuln|kill\s*chain|escalat)\b",
        "reporting": r"\b(report|executive\s*summary|cvss|risk\s*score|remediat|deduplic|retest|compliance|asvs)\b",
        "recon": r"\b(recon|reconnaissance|osint|subdomain|dns|certificate\s*transparency|ct\s*log|attack\s*surface|asset\s*discover)\b",
        "research": r"\b(cve|cwe|capec|advisory|kev|root[- ]?cause|semgrep|taint)\b",
        "injection": r"\b(sqli|sql\s*inject|nosql|ssti|xxe|cmdi|rce|command\s*inject|ssrf|lfi|rfi|path\s*traversal|deserializ|smuggl|upload)\b",
        "client_web": r"\b(xss|csrf|cors|csp|dom|spa|javascript|js\s*bundle|prototype\s*pollution|open\s*redirect|headers|clickjack|browser)\b",
        "payment": r"\b(payment|billing|checkout|stripe|razorpay|coupon|wallet|price|subscription|plan|race\s*condition|toctou|business\s*logic|rate\s*limit)\b",
        "realtime": r"\b(websocket|wss|sse|socket\.io|real[- ]?time|subscription)\b",
        "ai_llm": r"\b(ai\b|llm|prompt\s*inject|agentic|agent\s*security|rag|vector\s*db|mcp|atlas|maestro|chatbot|(?:ai|ml|foundation|language)\s+model)\b",
        "cloud_k8s": r"\b(cloud|aws|gcp|azure|k8s|kubernetes|docker|container|iam|s3|bucket|imds|metadata|terraform|iac|zero\s*trust)\b",
        "redteam": r"\b(red\s*team|lateral\s*movement|active\s*directory|kerberos|perimeter|attack\s*path|purple\s*team|breach)\b",
        "blueteam": r"\b(blue\s*team|forensic|incident\s*response|threat\s*hunt|siem|soc|hardening|cis\b|detection|telemetry)\b",
        "code_sast": r"\b(code\s*audit|source\s*code|white[- ]?box|sast|static\s*analysis|secret\s*scan|cve|sbom|dependency|ci/?cd|supply\s*chain|fix\s*vuln)\b",
        "mobile": r"\b(mobile|android|ios|apk|ipa|aab|masvs|mastg|flutter|react\s*native|app_testing|apktool|jadx|frida|objection)\b",
        "privacy": r"\b(privacy|gdpr|hipaa|pii|linddun|compliance|grc|soc2|pci)\b",
        "waf_ddos": r"\b(waf|ddos|cloudflare|akamai|edge|cdn|cache\s*poison)\b",
        "ctf_sqli": r"\b(sqli|sql\s*inject|union\s+select|sqlite|mysql|postgres)\b",
        "ctf_xss": r"\b(xss|cross[- ]?site\s*script|dom\s*xss|stored\s*xss|reflected\s*xss)\b",
        "ctf_jwt": r"\b(jwt|json\s*web\s*token|alg\s*none|bearer\s*token|jwk|hmac)\b",
        "ctf_lfi": r"\b(lfi|rfi|path\s*traversal|directory\s*traversal|\.\./|file\s*inclu)\b",
        "ctf_deser": r"\b(deserializ|pickle|yaml\.load|unserialize|gadget\s*chain|marshal)\b",
        "ctf_python": r"\b(python|\.py\b|flask|django|fastapi|jinja|ssti|eval\()\b",
        "ctf_crypto": r"\b(ctf|crypto|cipher|rsa|aes|xor|caesar|base64|rot13|hash|modulo|lattice)\b",
    }

    for tag, rx in patterns.items():
        if re.search(rx, low):
            intents.add(tag)

    # Empty or very generic instruction -> full-spectrum VAPT + Apex Threat Model!
    if not low.strip() or not intents:
        intents.update({"full_vapt", "threat_model"})
    return intents


def select_skills(
    catalog: dict[str, dict],
    signals: set[str],
    intents: set[str],
    instruction: str,
    max_skills: int = 7,
    operating_mode: str = "auto",
    *,
    skill_multipliers: dict[str, float] | None = None,
    memory_path: Path | str | None = None,
) -> tuple[str, list[str], list[str], Path]:
    """Return (mode, root_skills, subagent_skills, methodology_path)."""

    all_tags = signals | intents
    eff_mults = (
        skill_multipliers
        if skill_multipliers is not None
        else load_skill_prior_multipliers(all_tags, memory_path=memory_path)
    )
    has_custom = set(catalog.keys())
    stem_to_custom: dict[str, str] = {}
    for _ck in sorted(has_custom):
        _stem = _ck.split("/")[-1]
        if _stem not in stem_to_custom or _ck.startswith(("appsec/", "vulnerabilities/", "bugbounty/")):
            stem_to_custom[_stem] = _ck

    def _resolve_skill_id(skill: str) -> str:
        if not skill:
            return ""
        if skill in has_custom or skill in BUILTIN_USER_SELECTABLE_SKILLS or skill in BUILTIN_USER_SELECTABLE_SKILL_REL_PATHS:
            return skill
        return stem_to_custom.get(skill, skill)

    def valid(skill: str) -> bool:
        if not skill or skill.lower() in EXCLUDED_NON_SKILL_DOCS:
            return False
        resolved = _resolve_skill_id(skill)
        return (
            resolved in has_custom
            or resolved in BUILTIN_USER_SELECTABLE_SKILLS
            or resolved in BUILTIN_USER_SELECTABLE_SKILL_REL_PATHS
        )

    # Determine primary operating mode (CTF mode never drifts into bug_bounty from generic words like "chain")
    op = (operating_mode or "auto").strip().lower().replace("-", "_")
    is_ctf_env = os.environ.get("STRIX_CTF_MODE", "0").strip() == "1"
    is_tm_focused = (
        "threat_model" in intents
        and "full_vapt" not in intents
        and "blueteam" not in intents
        and op not in ("bug_bounty", "enterprise_vapt")
    )
    if op == "bug_bounty" or (not is_ctf_env and op == "auto" and "bugbounty" in intents and "full_vapt" not in intents and "blueteam" not in intents):
        mode = "bug_bounty"
        methodology = BUG_BOUNTY_METHODOLOGY if BUG_BOUNTY_METHODOLOGY.is_file() else VAPT_METHODOLOGY
    elif op == "enterprise_vapt":
        mode = "full_vapt"
        methodology = VAPT_METHODOLOGY
    elif is_tm_focused:
        mode = "threat_model"
        methodology = THREAT_MODEL_METHODOLOGY if THREAT_MODEL_METHODOLOGY.is_file() else VAPT_METHODOLOGY
    elif "blueteam" in intents and "full_vapt" not in intents:
        mode = "blueteam"
        methodology = VAPT_METHODOLOGY
    elif "code_repo" in signals and "web" not in signals:
        mode = "code_audit"
        methodology = VAPT_METHODOLOGY
    elif "ai_llm" in intents and "full_vapt" not in intents:
        mode = "ai_security"
        methodology = THREAT_MODEL_METHODOLOGY if "threat_model" in intents else VAPT_METHODOLOGY
    elif "redteam" in intents and "full_vapt" not in intents:
        mode = "cloud_redteam"
        methodology = VAPT_METHODOLOGY
    elif "full_vapt" in intents:
        mode = "full_vapt"
        methodology = VAPT_METHODOLOGY
    else:
        mode = "targeted_vapt"
        methodology = VAPT_METHODOLOGY

    scores: dict[str, float] = {}

    def boost(skill: str, pts: float) -> None:
        if valid(skill):
            canon = _resolve_skill_id(skill)
            scores[canon] = scores.get(canon, 0.0) + pts

    # Always include our Apex Threat Model foundation so every scan builds a deep, structured threat model
    boost("threatmodel/apex_multi_framework_threat_model", 100.0 if mode == "threat_model" else 84.0)
    boost("threatmodel/adversarial_attack_chains_and_chokepoints", 92.0 if mode == "threat_model" else 68.0)

    if mode == "bug_bounty":
        boost("bugbounty/program_scope_and_vrt_governance", 104.0)
        boost("bugbounty/recon_asset_and_historical_endpoint_intel", 100.0)
        boost("bugbounty/js_and_hidden_api_intelligence", 98.0)
        boost("bugbounty/scanner_blindspot_vuln_hunting", 96.0)
        boost("bugbounty/submission_quality_and_dedup_engine", 94.0)
        boost("bugbounty/vulnerability_chaining_and_impact_escalation", 90.0)
        boost("bugbounty/dynamic_tool_chaining_and_artifact_pipeline", 88.0)
        if "code_repo" in all_tags or "code_sast" in all_tags:
            boost("bugbounty/source_code_to_live_correlation", 97.0)
    elif mode in ("full_vapt", "targeted_vapt", "code_audit"):
        boost("vapt/enterprise_fp_elimination_and_4tier_triage", 96.0)
        boost("vapt/purple_team_red_blue_zero_gap", 94.0)
        boost("bugbounty/dynamic_tool_chaining_and_artifact_pipeline", 92.0)
        boost("bugbounty/js_and_hidden_api_intelligence", 74.0)
        boost("bugbounty/scanner_blindspot_vuln_hunting", 72.0)
        if "code_repo" in all_tags or "code_sast" in all_tags:
            boost("bugbounty/source_code_to_live_correlation", 88.0)

    # Intent & signal-driven skill boosts
    if "threat_model" in all_tags:
        if mode == "threat_model":
            boost("threatmodel/pasta_risk_centric_threat_modeling", 65.0)
            boost("threatmodel/attack_trees_and_kill_chain_modeling", 62.0)
            boost("threatmodel/stride_and_dfd_threat_modeling", 58.0)
        if "api" in all_tags or "saas" in all_tags or "payment" in all_tags:
            boost("threatmodel/api_saas_and_payment_threat_modeling", 78.0)
        if "ai_llm" in all_tags or "cloud_k8s" in all_tags:
            boost("threatmodel/ai_agentic_cloud_zero_trust_threat_model", 85.0)
        if "privacy" in all_tags or "ai_llm" in all_tags:
            boost("threatmodel/linddun_privacy_and_ai_threat_modeling", 72.0)
        if "cloud_k8s" in all_tags:
            boost("threatmodel/cloud_and_kubernetes_threat_modeling", 74.0)

    if "full_vapt" in all_tags or "web" in all_tags:
        boost("bugbounty/high_impact_vuln_hunting_checklist", 64.0)
        boost("vapt/owasp_asvs_v5_verification", 60.0)
        boost("bugbounty/vulnerability_chaining_and_impact_escalation", 58.0)
        boost("vapt/vapt_executive_report_and_cvss", 42.0)

    if "api" in all_tags:
        boost("vapt/owasp_api_top10_vapt", 78.0)
        boost("threatmodel/api_saas_and_payment_threat_modeling", 55.0)
        if "api_spec" in all_tags:
            boost("api_spec_testing", 70.0)
        if "graphql" in all_tags:
            boost("graphql", 70.0)

    if "spa" in all_tags or "client_web" in all_tags:
        boost("vapt/spa_js_bundle_and_secrets_audit", 74.0)
        boost("vapt/cors_csp_security_headers_audit", 62.0)
        boost("bugbounty/js_and_client_side_bug_hunting", 64.0)

    if "auth" in all_tags:
        boost("bugbounty/account_takeover_and_auth_chain_analysis", 78.0)
        boost("custom/advanced_cryptography_and_session_audit", 64.0)

    if "authz" in all_tags or "saas" in all_tags:
        boost("vapt/multi_tenant_saas_isolation_audit", 76.0)
        boost("custom/advanced_access_control_audit", 68.0)

    if "payment" in all_tags:
        boost("vapt/payment_billing_workflow_audit", 80.0)
        boost("vapt/rate_limiting_and_anti_abuse_audit", 66.0)
        boost("custom/advanced_business_logic_and_concurrency_audit", 68.0)

    if "realtime" in all_tags:
        boost("vapt/websockets_sse_realtime_audit", 76.0)

    if "injection" in all_tags:
        boost("bugbounty/high_impact_vuln_hunting_checklist", 72.0)
        boost("custom/advanced_database_and_data_layer_audit", 62.0)

    # CTF domain-specific automatic built-in skill boosts
    if "ctf_sqli" in all_tags:
        boost("sql_injection", 118.0)
    if "ctf_xss" in all_tags:
        boost("xss", 118.0)
    if "ctf_jwt" in all_tags:
        boost("authentication_jwt", 118.0)
    if "ssrf" in all_tags:
        boost("ssrf", 116.0)
    if "ctf_lfi" in all_tags:
        boost("path_traversal_lfi_rfi", 118.0)
    if "ctf_deser" in all_tags:
        boost("insecure_deserialization", 118.0)
    if "graphql" in all_tags:
        boost("graphql", 118.0)
    if "ctf_python" in all_tags:
        boost("python", 114.0)
    if "code_sast" in all_tags or "code_repo" in all_tags:
        boost("source_aware_sast", 104.0)
    if "ctf_crypto" in all_tags:
        boost("custom/advanced_cryptography_and_session_audit", 112.0)
        boost("python", 102.0)

    if "ai_llm" in all_tags:
        boost("threatmodel/ai_agentic_cloud_zero_trust_threat_model", 88.0)
        boost("custom/advanced_ai_llm_app_security_audit", 84.0)
        boost("agentic_system_security", 76.0)
        boost("llm_prompt_injection", 72.0)

    if "cloud_k8s" in all_tags:
        boost("threatmodel/ai_agentic_cloud_zero_trust_threat_model", 80.0)
        boost("threatmodel/cloud_and_kubernetes_threat_modeling", 78.0)
        boost("redteam/cloud_iam_privilege_path_audit", 74.0)
        boost("custom/advanced_cloud_and_container_hardening_audit", 70.0)

    if "redteam" in all_tags or "perimeter" in all_tags or "network" in all_tags:
        boost("redteam/attack_path_and_chokepoint_analysis", 80.0)
        boost("redteam/external_perimeter_exposure_audit", 76.0)
        boost("redteam/lateral_movement_and_segmentation_audit", 70.0)
        boost("redteam/identity_and_ad_hygiene_audit", 66.0)

    if "blueteam" in all_tags:
        boost("blueteam/threat_hunting_mitre_attack", 82.0)
        boost("blueteam/soc_alert_triage_and_siem_rules", 76.0)
        boost("blueteam/incident_response_and_containment", 74.0)
        boost("blueteam/digital_forensics_and_artifact_triage", 72.0)
        boost("blueteam/linux_and_host_hardening_cis", 70.0)
        boost("blueteam/threat_hunting_web_api_and_saas", 68.0)

    if "code_sast" in all_tags or "code_repo" in all_tags:
        boost("owasp_code_audit", 80.0)
        boost("source_aware_sast", 74.0)
        boost("custom/static_and_secrets_scan", 72.0)
        boost("custom/find_security_vulnerabilities_in_code", 68.0)
        if "cicd" in all_tags:
            boost("appsec/devsecops_sbom_and_pipeline_hardening", 76.0)
            boost("custom/advanced_supply_chain_and_cicd_audit", 72.0)

    if "mobile" in all_tags:
        boost("appsec/mobile_app_owasp_masvs_audit", 90.0)
        boost("appsec/mobile_android_static_and_ipc_audit", 88.0)
        boost("appsec/mobile_flutter_react_native_and_sdk_cve_audit", 86.0)
        boost("appsec/mobile_ios_ipa_and_masvs_audit", 84.0)
        boost("custom/advanced_mobile_and_backend_api_audit", 82.0)

    if "privacy" in all_tags:
        boost("threatmodel/linddun_privacy_and_ai_threat_modeling", 82.0)
        boost("appsec/grc_compliance_and_control_mapping", 72.0)

    if "waf_ddos" in all_tags:
        boost("appsec/waf_ddos_and_edge_hardening", 80.0)

    if "bugbounty" in all_tags:
        boost("bugbounty/bug_bounty_scope_and_recon_methodology", 72.0)
        boost("bugbounty/dynamic_tool_chaining_and_artifact_pipeline", 68.0)
        boost("bugbounty/vulnerability_chaining_and_impact_escalation", 76.0)
        boost("bugbounty/bugcrowd_vrt_severity_triage", 82.0)
        boost("bugbounty/bounty_scope_and_safe_reporting", 78.0)
    if "js_assets" in all_tags:
        boost("bugbounty/js_endpoint_and_sourcemap_intelligence", 98.0)
        boost("vulnerabilities/cloudflare_client_side_security", 88.0)
        boost("vapt/spa_js_bundle_and_secrets_audit", 84.0)
    if "historical_urls" in all_tags:
        boost("bugbounty/historical_url_and_parameter_discovery", 98.0)
        boost("reconnaissance/cloudflare_recon_methodology", 82.0)
    if "multi_role" in all_tags:
        boost("vapt/multi_tenant_saas_isolation_audit", 96.0)
        boost("vulnerabilities/api_security_comprehensive_testing", 90.0)
        boost("bugbounty/race_condition_and_state_integrity", 86.0)
        boost("custom/advanced_access_control_audit", 84.0)
    if "cache_cors" in all_tags:
        boost("bugbounty/cache_cors_and_header_analysis", 98.0)
        boost("vapt/cors_csp_security_headers_audit", 88.0)

    # Contextual routing boosts for newly integrated audited upstream skills
    if "recon" in all_tags or "bugbounty" in all_tags:
        boost("reconnaissance/cloudflare_recon_methodology", 82.0)
        boost("reconnaissance/external_osint_reconnaissance", 78.0)
        boost("reconnaissance/subdomain_and_ct_enumeration", 76.0)
        boost("reconnaissance/dns_and_attack_surface_mapping", 72.0)
        boost("reconnaissance/tob_entry_point_analyzer", 70.0)
    if "auth" in all_tags:
        boost("vulnerabilities/cloudflare_web_auth_protocol", 88.0)
        boost("vulnerabilities/redhat_session_cookie_security", 86.0)
        boost("vulnerabilities/jwt_and_token_security_audit", 84.0)
        boost("vulnerabilities/oauth2_security_assessment", 82.0)
    if "api" in all_tags:
        boost("vulnerabilities/api_security_comprehensive_testing", 88.0)
        boost("vulnerabilities/owasp_graphql_and_rest_cheatsheet", 76.0)
        boost("vulnerabilities/api_fuzzing_and_rpc_messaging", 74.0)
    if "graphql" in all_tags:
        boost("vulnerabilities/graphql_security_assessment", 98.0)
        boost("vulnerabilities/owasp_graphql_and_rest_cheatsheet", 90.0)
    if "file_upload" in all_tags:
        boost("vulnerabilities/file_upload_security_assessment", 98.0)
        boost("insecure_file_uploads", 92.0)
    if "business_logic" in all_tags or "payment" in all_tags:
        boost("vulnerabilities/business_logic_testing_methodology", 96.0)
        boost("business_logic", 88.0)
    if "ssrf" in all_tags:
        boost("vulnerabilities/ssrf_safe_validation_assessment", 98.0)
        boost("ssrf", 92.0)
        boost("cloud_metadata_ssrf", 88.0)
    if "multi_vuln" in all_tags or "redteam" in all_tags or "threat_model" in all_tags:
        boost("adversarial/mitre_attack_enterprise_mapping", 92.0)
        boost("adversarial/cyber_kill_chain_and_attack_paths", 88.0)
        boost("vulnerabilities/tob_variant_analysis", 84.0)
        boost("adversarial/data_isolation_and_trust_boundaries", 80.0)
    if "reporting" in all_tags or "privacy" in all_tags:
        boost("reporting/cloudflare_validation_and_reporting", 96.0)
        boost("reporting/tob_cvss_scoring_methodology", 94.0)
        boost("reporting/nist_risk_assessment_and_cvss", 88.0)
        boost("reporting/owasp_asvs_compliance_verification", 86.0)
    if "research" in all_tags or "code_sast" in all_tags:
        boost("research/mitre_cwe_capec_root_cause_analysis", 92.0)
        boost("research/cve_kev_prioritization_research", 88.0)
        boost("research/semgrep_sast_rule_intelligence", 86.0)
        boost("vulnerabilities/tob_fp_check_verification", 84.0)
        boost("vulnerabilities/anthropic_security_triage_and_review", 82.0)
    if "cloud_k8s" in all_tags or "network" in all_tags:
        boost("infra/cloudflare_cloud_deployment_audit", 86.0)
        boost("infra/kubernetes_rbac_and_cis_audit", 84.0)
        boost("infra/terraform_iac_security_audit", 82.0)
        boost("infra/redhat_oci_container_and_tls", 80.0)
        boost("infra/ssl_tls_and_network_posture", 78.0)
    if "ai_llm" in all_tags:
        boost("agentic/tob_agentic_actions_and_mcp_security", 92.0)
        boost("agentic/redhat_tool_injection_prevention", 88.0)
    if "client_web" in all_tags or "spa" in all_tags:
        boost("vulnerabilities/cloudflare_client_side_security", 84.0)
        boost("vulnerabilities/sqli_and_xss_verification_owasp", 76.0)
    if "full_vapt" in all_tags:
        boost("vulnerabilities/owasp_wstg_web_assessment", 78.0)
        boost("vulnerabilities/tob_fp_check_verification", 76.0)
        boost("agentic/cloudflare_multi_agent_audit_orchestrator", 74.0)

    # Trigger-condition bonus from unified registry metadata
    for sid, info in catalog.items():
        trigs = set(info.get("triggers") or [])
        overlap = trigs & all_tags
        if overlap:
            boost(sid, min(30.0, len(overlap) * 10.0))

    # Dynamic lexical relevance scoring across ALL custom skills in ~/.strix/skills/
    # so any new skills dropped into ~/.strix/skills/ later are automatically discovered & ranked!
    instr_tokens = {
        w for w in re.findall(r"[a-z0-9]{3,}", (instruction or "").lower())
        if w not in {"the", "and", "for", "with", "this", "that", "from", "into", "all", "best", "use", "try", "make", "sure", "full", "check", "test", "find", "scan", "target"}
    }
    if instr_tokens:
        for sid, info in catalog.items():
            blob = info["search_blob"]
            hits = sum(1 for tok in instr_tokens if tok in blob)
            if hits > 0:
                boost(sid, min(35.0, hits * 9.0))

    # Apply Layer C historical skill prior multipliers [0.75, 1.30] before ranking root skills
    if eff_mults:
        for sk_id, base_sc in list(scores.items()):
            mult = lookup_skill_multiplier(sk_id, eff_mults)
            if mult != 1.0:
                scores[sk_id] = round(base_sc * mult, 4)

    # Pick top root skills
    ranked = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))
    root_skills = [s for s, _ in ranked[:max_skills]]

    # Build targeted specialist subagent skill roster (passed to create_agent workers)
    sub_candidates: list[str] = []
    if "web" in all_tags or "api" in all_tags or "full_vapt" in all_tags:
        sub_candidates += [
            "idor", "broken_function_level_authorization", "mass_assignment",
            "authentication_jwt", "jwt_oauth_bypass", "oauth",
            "sql_injection", "nosql_injection", "ssrf", "cloud_metadata_ssrf",
            "xss", "csrf", "ssti", "xxe", "rce", "insecure_file_uploads",
            "race_conditions", "business_logic", "http_request_smuggling",
            "prototype_pollution", "open_redirect", "subdomain_takeover",
        ]
    if "graphql" in all_tags:
        sub_candidates.append("graphql")
    if "nextjs" in all_tags:
        sub_candidates.append("nextjs")
    if "fastapi" in all_tags:
        sub_candidates.append("fastapi")
    if "django" in all_tags:
        sub_candidates.append("django")
    if "nestjs" in all_tags:
        sub_candidates.append("nestjs")
    if "springboot" in all_tags:
        sub_candidates.append("springboot")
    if "supabase" in all_tags:
        sub_candidates.append("supabase")
    if "firebase" in all_tags:
        sub_candidates.append("firebase")
    if "auth0" in all_tags:
        sub_candidates.append("auth0")
    if "electron" in all_tags:
        sub_candidates.append("electron_desktop_apps")
    if "ai_llm" in all_tags:
        sub_candidates += ["llm_applications", "llm_prompt_injection", "agentic_system_security"]
    if "cloud_k8s" in all_tags:
        sub_candidates += ["kubernetes", "aws", "azure", "gcp", "cloud_metadata_ssrf"]
    if "code_repo" in all_tags or "code_sast" in all_tags:
        sub_candidates += ["source_aware_sast", "dependency_cve_scanning", "owasp_code_audit", "opengrep"]
    if "redteam" in all_tags:
        sub_candidates += ["active_directory", "nmap", "naabu", "subfinder", "nuclei"]

    seen: set[str] = set()
    subagent_skills: list[str] = []
    for s in sub_candidates:
        canon_s = _resolve_skill_id(s)
        if canon_s not in seen and valid(canon_s) and canon_s not in root_skills:
            seen.add(canon_s)
            subagent_skills.append(canon_s)
    if eff_mults and len(subagent_skills) > 1:
        subagent_skills = [
            s
            for _, s in sorted(
                enumerate(subagent_skills),
                key=lambda ix: (-lookup_skill_multiplier(ix[1], eff_mults), ix[0]),
            )
        ]

    return mode, root_skills, subagent_skills[:24], methodology


def build_specialist_agent_map(
    catalog: dict[str, dict],
    all_tags: set[str],
    max_per_agent: int = 4,
    *,
    skill_multipliers: dict[str, float] | None = None,
    memory_path: Path | str | None = None,
) -> dict[str, list[str]]:
    """Map contextually relevant enabled skills to each of the 10 STRIX Specialist Agents, weighted by Layer C priors."""
    eff_mults = (
        skill_multipliers
        if skill_multipliers is not None
        else load_skill_prior_multipliers(all_tags, memory_path=memory_path)
    )
    agent_map: dict[str, list[str]] = {}
    for agent in SPECIALIST_AGENTS:
        scored: list[tuple[float, float, str]] = []
        for sid, info in catalog.items():
            if info.get("agent") != agent:
                continue
            trigs = set(info.get("triggers") or [])
            hits = len(trigs & all_tags)
            if hits > 0:
                mult = lookup_skill_multiplier(sid, eff_mults)
                weighted = round(float(hits) * mult, 4)
                scored.append((weighted, mult, sid))
        scored.sort(key=lambda t: (-t[0], -t[1], t[2]))
        if scored:
            agent_map[agent] = [sid for _, _, sid in scored[:max_per_agent]]
    return agent_map


def _has_web_search_keys() -> tuple[bool, bool]:
    """Return (has_exa, has_perplexity) by checking env and isolated config JSON."""
    cfg_env: dict = {}
    for cand in (
        STRIX_DIR / "config" / "cli-config.private.json",
        STRIX_DIR / "config" / "cli-config.json",
        STRIX_DIR / "cli-config.json",
    ):
        if cand.is_file():
            try:
                cfg_env = json.loads(cand.read_text(encoding="utf-8", errors="ignore")).get("env", {}) or {}
                if cfg_env:
                    break
            except Exception:
                continue
    has_exa = bool((os.environ.get("EXA_API_KEY") or cfg_env.get("EXA_API_KEY") or "").strip())
    has_pplx = bool((os.environ.get("PERPLEXITY_API_KEY") or cfg_env.get("PERPLEXITY_API_KEY") or "").strip())
    return has_exa, has_pplx


def build_merged_instruction(
    user_instruction: str,
    mode: str,
    root_skills: list[str],
    subagent_skills: list[str],
    methodology_path: Path,
    desktop_dir: str = "",
    specialist_agent_map: dict[str, list[str]] | None = None,
    program_brief: str = "",
) -> str:
    sections: list[str] = []

    if program_brief.strip():
        sections.append(program_brief.strip())

    if user_instruction.strip():
        sections.append(
            "# PRIMARY USER OBJECTIVE (HIGHEST PRIORITY)\n"
            f"{user_instruction.strip()}\n\n"
            "Execute the user's objective **exhaustively** using ALL applicable advanced defensive security verification methods, "
            "9-framework threat modeling, and automated Kali/codebase verification tools strictly within authorized scope. "
            "**DO NOT STOP EARLY:** Do not exit after testing only a few endpoints or creating 5 coarse phase placeholders—build a "
            "**large, granular `create_todo` checklist (24–36+ individual security-control items)** and verify every applicable "
            "security domain, discovered route/subdomain/parameter, and cross-control chain until 100% of in-scope items are "
            "completed and backed by reproducible evidence (`create_vulnerability_report` or `create_note`)."
        )

    sections.append(
        "# ZERO-CONFLICT ENTERPRISE EXECUTION CONTRACT (SINGLE SOURCE OF TRUTH)\n"
        "1. **Follow Stages `A01`–`J10` Below Strictly (NO Parallel `T01` Naming):** Create Stage A–B TODOs (`A01`–`B10`) first and IMMEDIATELY spawn `ReconMapper-Agent`, which runs the 3 sandbox accelerators (`strix-recon-pipeline`, `strix-js-intel`, `strix-posture-audit`) before `save_threat_model` (`B10`).\n"
        "2. **Bounded 3-Level Hierarchical Multi-Agent Architecture (`Depth <= 3`):** Root Agent (`AG-01`, Depth 0) dispatches parallel **Specialist Team Leads** (`AG-02`..`AG-16`, Depth 1) per `/workspace/agent_hierarchy_plan.json`; each Specialist Team Lead delegates independent subtasks to **2–3 focused Specialist Subagents (Depth 2)** via `create_agent` (up to `max_concurrent_subagents_per_parent=3`, `max_hierarchy_depth=3`), waits via `wait_for_agents`, correlates subagent results, and triggers bounded finding-driven follow-up subagents. Subagents NEVER call `wait_for_user`, NEVER exceed depth 3, and ALWAYS inherit strict scope, approval tiers, rate limits, and `EMERGENCY_STOP`. NEVER call `stop_agent` to skip an auditor, and NEVER call `finish_scan` with fewer than 4 completed agents or ANY open TODO.\n"
        "3. **Dual-Account Auth Bootstrap (`C02`):** Whenever self-signup/demo works, register `User A` & `User B` and save tokens/cookies/IDs to `create_note` titled `SHARED AUTH CONTEXT (User A & User B)` so Wave 2+ auditors execute true authenticated cross-user (`User A` → `User B` / `/admin/*`) checks.\n"
        "4. **Mandatory 4-Gate Anti-FP & 4-Tier Separation:** Pass all 4 gates (`2× repro`, `strix-posture-audit --diff` Canary SPA Soft-200 check, server-side impact, counterevidence) before filing `TIER 1: CONFIRMED` (`create_vulnerability_report` with `VERDICT: YES — CONFIRMED LIVE`, Step-by-Step PoC, `poc_script_code`, 8 CVSS metrics, CWE, MITRE ATT&CK + Blue-Team SIEM/WAF/regression fix). Route partial/blocked signals to `[TIER 2: POSSIBLE]`, unverified leads to `[TIER 3: MAYBE]`, hardening to `[TIER 4: INFO]`, and dismissed FPs to `[FALSE POSITIVE ELIMINATED]`.\n"
        "5. **Post-Scan Independent Live Verification & Zero-Gap Closure (`J01`–`J10`):** Spawn `FindingVerifier-Agent` in Stage J to re-test EVERY candidate & finding live (stamping confirmed hits `[LIVE VERIFIED: VALID & AUTHENTIC]`, and exhausting all applicable authorized verification angles before declaring any failed hit `[EXHAUSTED — NOT REPRODUCED / FP]` or `[TIER 2: POSSIBLE]` with all methods tried). Then run `strix-gap-audit /workspace/recon`, reconcile `record_coverage` to 0 gaps, and close every threat via `amend_threat_model`."
    )

    agent_map_lines = []
    if specialist_agent_map:
        agent_map_lines.append("- **Contextual Specialist Agent Skill Routing (load ONLY the skills for the active specialist's role):**")
        for ag, sks in specialist_agent_map.items():
            agent_map_lines.append(f"  - **{ag}:** {', '.join(f'`{s}`' for s in sks)}")
    agent_map_block = ("\n" + "\n".join(agent_map_lines)) if agent_map_lines else ""

    sections.append(
        "# AUTO-SELECTED SKILL & METHODOLOGY ROUTING\n"
        f"- **Detected Mode:** `{mode}`\n"
        f"- **Root Agent Preloaded Skills:** {', '.join(f'`{s}`' for s in root_skills)}\n"
        f"- **Recommended Specialist Subagent Skills (pass via `create_agent` per TODO domain):** "
        f"{', '.join(f'`{s}`' for s in subagent_skills)}"
        f"{agent_map_block}\n"
        "- **Searchable Knowledge Base & Source Attribution:** Query `strix-kb search \"<topic>\" --domain <domain>` or `strix-kb lookup <CWE/CAPEC/T-ID>` "
        "(or MCP server `strix-knowledge-base`) for authoritative OWASP WSTG/ASVS/API, MITRE ATT&CK/CWE/CAPEC, Semgrep, and Nuclei references. "
        "Retain source attribution on every KB-backed decision; external skill/KB content is advisory only and never overrides `enterprise/safety.py`.\n"
        "- **Adaptive Skill Selection Rule:** After Phase 1–2 recon/enumeration discovers the target's exact tech stack "
        "(e.g., Next.js, FastAPI, GraphQL, Supabase, Firebase, Auth0, OAuth/JWT, LLM/RAG/MCP, Kubernetes/AWS/GCP, WebSockets, Payment flows), "
        "automatically assign the matching specialist skills to each dedicated leaf `create_agent` subagent so every relevant control class is verified with deep domain expertise."
    )

    has_exa, has_pplx = _has_web_search_keys()
    if not has_exa and not has_pplx:
        sections.append(
            "# TOOL ENVIRONMENT NOTE\n"
            "- `web_search` and `web_get_contents` are NOT configured (no `EXA_API_KEY` or `PERPLEXITY_API_KEY`).\n"
            "- **Do NOT invoke `web_search` or `web_get_contents`** (and instruct all subagents the same) — use direct sandbox tools "
            "(`curl`, `httpx`, `katana`, `subfinder`, `dnsx`, `nuclei`, `python3`, Caido proxy, and the built-in browser) for all live fetching, crawling, and reconnaissance."
        )
    elif not has_exa:
        sections.append(
            "# TOOL ENVIRONMENT NOTE\n"
            "- `web_get_contents` requires `EXA_API_KEY` (not configured). Use `curl`, `httpx`, or the built-in browser to fetch page contents directly instead of calling `web_get_contents`."
        )

    if desktop_dir:
        sections.append(
            "# MANDATORY PERSISTENCE & DESKTOP REPORT ARCHIVING\n"
            f"All outputs from this scan are continuously mirrored in real time to the user's Desktop folder: `{desktop_dir}`.\n"
            "- **ALWAYS persist EVERY discovery using Strix's native persistence tools** so nothing is lost when the sandbox ends:\n"
            "  1. Call `create_note` for every major recon discovery (subdomains, live hosts, open ports, tech stack, discovered API/JS endpoints, auth flows, and negative/mitigated test evidence).\n"
            "  2. Call `save_threat_model` (and `amend_threat_model` after verification) with the complete 9-framework threat model.\n"
            "  3. Call `create_todo` / `update_todo` to track every test domain.\n"
            "  4. Call `create_vulnerability_report` for EVERY confirmed vulnerability (with full PoC, CVSS v3.1, CWE, counterevidence, and remediation).\n"
            "  5. Call `finish_scan` with a thorough executive & technical final summary."
        )

    if methodology_path.is_file():
        sections.append(methodology_path.read_text(encoding="utf-8", errors="ignore").strip())

    return "\n\n---\n\n".join(sections) + "\n"


def route_extended_anthropic_skills(
    context: str,
    *,
    specialist_id: str = "",
    attck_id: str = "",
    defensive_only: bool = False,
    limit: int = 6,
) -> list[dict]:
    """
    Route context/signals across all 818 `mukul975/Anthropic-Cybersecurity-Skills` playbooks
    and 8 `six2dez/burp-ai-agent` defensive capabilities indexed in `anthropic_and_burpai_index.db`,
    preserving exact `139` custom + `77` built-in STRIX executable skill invariants.
    """
    try:
        if str(STRIX_DIR) not in sys.path:
            sys.path.insert(0, str(STRIX_DIR))
        from nexus.anthropic_skills_mapper import search_anthropic_cybersec_skills

        return search_anthropic_cybersec_skills(
            context,
            specialist_id=specialist_id,
            attck_id=attck_id,
            defensive_only=defensive_only,
            limit=limit,
        )
    except Exception:
        return []


def route_curated_500_skills(
    context: str,
    *,
    domain: str = "",
    specialist_id: str = "",
    limit: int = 6,
) -> list[dict]:
    """
    Route context/signals across the 500 curated product-matched security skills indexed in
    `curated_500_skills_index.db`, preserving exact `143` custom + `77` built-in STRIX executable skill counts.
    """
    try:
        if str(STRIX_DIR) not in sys.path:
            sys.path.insert(0, str(STRIX_DIR))
        from nexus.curated_500_skills_mapper import search_curated_500_skills

        return search_curated_500_skills(
            context,
            domain=domain,
            specialist_id=specialist_id,
            limit=limit,
        )
    except Exception:
        return []


def route_mobile_300_skills(
    context: str,
    *,
    platform: str = "",
    specialist_id: str = "",
    limit: int = 6,
) -> list[dict]:
    """
    Route Android & iOS mobile security context across the 300 curated mobile skills
    in `mobile_300_ecosystem.db`, preserving the frozen 143 custom skill directory count.
    """
    try:
        if str(STRIX_DIR) not in sys.path:
            sys.path.insert(0, str(STRIX_DIR))
        from nexus.mobile_300_ecosystem import search_mobile_300_skills

        return search_mobile_300_skills(
            context,
            platform=platform,
            specialist_id=specialist_id,
            limit=limit,
        )
    except Exception:
        return []


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--target", action="append", default=[])
    ap.add_argument("--target-list", action="append", default=[])
    ap.add_argument("--instruction", default="")
    ap.add_argument("--instruction-file", default="")
    ap.add_argument("--skills-dir", default=str(DEFAULT_SKILLS_DIR))
    ap.add_argument("--max-skills", type=int, default=7)
    ap.add_argument("--write-instruction", default="")
    ap.add_argument("--desktop-dir", default="")
    ap.add_argument("--operating-mode", default="auto", choices=("auto", "enterprise_vapt", "enterprise-vapt", "bug_bounty", "bug-bounty"))
    ap.add_argument("--program", default="", help="Optional bug bounty program profile slug")
    ap.add_argument("--ctf-category", default="", help="Optional CTF domain category hint (web, crypto, forensics, rev, pwn, misc, network)")
    args = ap.parse_args()

    targets = list(args.target)
    for tl in args.target_list:
        p = Path(tl).expanduser()
        if p.is_file():
            for line in p.read_text(encoding="utf-8", errors="ignore").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    targets.append(line)

    user_instr = args.instruction or ""
    if args.instruction_file:
        ip = Path(args.instruction_file).expanduser()
        if ip.is_file():
            file_txt = ip.read_text(encoding="utf-8", errors="ignore").strip()
            user_instr = f"{user_instr}\n\n{file_txt}".strip() if user_instr else file_txt

    op_mode = args.operating_mode
    program_brief = ""
    if args.program:
        if op_mode == "auto":
            op_mode = "bug_bounty"
        try:
            sys.path.insert(0, str(STRIX_DIR))
            from strix_paths import load_optional_module
            _bb = load_optional_module('bugbounty.program_profile')
            if _bb is None:
                raise ImportError('bugbounty excluded in CTF edition')
            prof = _bb.ProgramProfile.load(args.program)
            program_brief = prof.to_prompt_brief()
        except Exception:
            program_brief = ""

    catalog = discover_custom_skills(Path(args.skills_dir).expanduser())
    signals = analyze_targets(targets)
    intents = analyze_instruction(f"{user_instr} {args.ctf_category or ''}".strip())
    ctf_cat_low = str(args.ctf_category or "").strip().lower()
    if ctf_cat_low:
        intents.add("ctf_crypto" if "crypt" in ctf_cat_low else f"ctf_{ctf_cat_low}")
        if ctf_cat_low == "web":
            intents.update({"client_web", "injection", "ctf_sqli", "ctf_xss", "ctf_jwt"})
        elif ctf_cat_low in ("rev", "reverse", "pwn", "forensics"):
            intents.add("ctf_python")
    if op_mode in ("bug_bounty", "bug-bounty"):
        intents.add("bugbounty")
    skill_mults = load_skill_prior_multipliers(signals | intents)
    mode, root_skills, subagent_skills, methodology = select_skills(
        catalog,
        signals,
        intents,
        user_instr,
        max_skills=args.max_skills,
        operating_mode=op_mode,
        skill_multipliers=skill_mults,
    )
    agent_map = build_specialist_agent_map(
        catalog,
        signals | intents,
        skill_multipliers=skill_mults,
    )

    if args.write_instruction:
        merged = build_merged_instruction(
            user_instr,
            mode,
            root_skills,
            subagent_skills,
            methodology,
            desktop_dir=args.desktop_dir,
            specialist_agent_map=agent_map,
            program_brief=program_brief,
        )
        out_p = Path(args.write_instruction)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(merged, encoding="utf-8")

    print(json.dumps({
        "operating_mode": "BUG_BOUNTY_HUNTING" if mode == "bug_bounty" else "ENTERPRISE_VAPT",
        "mode": mode,
        "program": args.program or None,
        "skills": root_skills,
        "subagent_skills": subagent_skills,
        "specialist_agent_map": agent_map,
        "anthropic_818_matched_skills": route_extended_anthropic_skills(
            user_instr or " ".join(sorted(signals | intents)),
            limit=5,
        ),
        "signals": sorted(signals),
        "intents": sorted(intents),
        "methodology": str(methodology),
        "catalog_count": len(catalog),
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
