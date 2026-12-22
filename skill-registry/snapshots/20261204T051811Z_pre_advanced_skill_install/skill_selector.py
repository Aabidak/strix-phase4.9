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

HOME = Path.home()
STRIX_DIR = HOME / ".strix"
DEFAULT_SKILLS_DIR = STRIX_DIR / "skills"
VAPT_METHODOLOGY = STRIX_DIR / "prompts" / "default_full_vapt_methodology.txt"
THREAT_MODEL_METHODOLOGY = STRIX_DIR / "prompts" / "advanced_threat_model_methodology.txt"

# Built-in Strix skills (validated against strix.real)
BUILTIN_SKILLS = {
    "active_directory", "agent_browser", "agentic_system_security", "api_security_testing",
    "api_spec_testing", "argument_injection", "asset_discovery", "auth0", "authentication_jwt",
    "aws", "azure", "broken_function_level_authorization", "browser_security", "business_logic",
    "cloud_metadata_ssrf", "csrf", "dependency_cve_scanning", "django", "electron_desktop_apps",
    "fastapi", "ffuf", "firebase", "gcp", "grafana_prometheus", "graphql", "header_injection",
    "http_request_smuggling", "httpx", "hurl", "hypothesis", "idor", "information_disclosure",
    "infrastructure_lifecycle", "insecure_deserialization", "insecure_file_uploads",
    "jwt_oauth_bypass", "katana", "kubernetes", "llm_applications", "llm_prompt_injection",
    "mass_assignment", "naabu", "nestjs", "nextjs", "nmap", "nosql_injection", "npx_confusion",
    "nuclei", "oauth", "open_redirect", "opengrep", "owasp_code_audit", "owasp_top_10_testing",
    "path_traversal_lfi_rfi", "prototype_pollution", "python", "query_language_injection",
    "race_conditions", "rce", "semantic_confusion", "source_aware_sast", "springboot",
    "sql_injection", "sqlmap", "ssrf", "ssti", "subdomain_takeover", "subfinder", "supabase",
    "vuln_triage_and_remediation", "weak_password_detection", "xss", "xxe",
}


def discover_custom_skills(skills_dir: Path) -> dict[str, dict]:
    """Scan ~/.strix/skills/<cat>/<name>.md and extract YAML frontmatter."""
    catalog: dict[str, dict] = {}
    if not skills_dir.is_dir():
        return catalog
    for md in sorted(skills_dir.rglob("*.md")):
        try:
            rel = md.relative_to(skills_dir)
            if len(rel.parts) < 2:
                continue
            cat = rel.parts[0]
            stem = md.stem
            skill_id = f"{cat}/{stem}"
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
            catalog[skill_id] = {
                "id": skill_id,
                "name": name,
                "category": cat,
                "description": desc,
                "search_blob": f"{cat} {name} {stem} {desc}".lower(),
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
                if low.endswith((".json", ".yaml", ".yml")) and any(k in low for k in ("openapi", "swagger", "postman", "api")):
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
                if "androidmanifest.xml" in entries or "android" in entries or "ios" in entries:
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
        "bugbounty": r"\b(bug\s*bounty|bounty|chain|chaining|high\s*impact|recon|subdomain|hunt)\b",
        "api": r"\b(api|rest|graphql|grpc|swagger|openapi|postman|bola|bfla|mass\s*assignment|endpoint)\b",
        "auth": r"\b(auth|login|jwt|oauth|oidc|saml|mfa|otp|session|ato|account\s*takeover|sso|password|token|cookie)\b",
        "authz": r"\b(idor|bola|bfla|rbac|abac|tenant|multi[- ]tenant|isolation|privilege|escalation|admin|role)\b",
        "injection": r"\b(sqli|sql\s*inject|nosql|ssti|xxe|cmdi|rce|command\s*inject|ssrf|lfi|rfi|path\s*traversal|deserializ|smuggl|upload)\b",
        "client_web": r"\b(xss|csrf|cors|csp|dom|spa|javascript|js\s*bundle|prototype\s*pollution|open\s*redirect|headers|clickjack|browser)\b",
        "payment": r"\b(payment|billing|checkout|stripe|razorpay|coupon|wallet|price|subscription|plan|race\s*condition|toctou|business\s*logic|rate\s*limit)\b",
        "realtime": r"\b(websocket|wss|sse|socket\.io|real[- ]?time|subscription)\b",
        "ai_llm": r"\b(ai\b|llm|prompt\s*inject|agentic|agent\s*security|rag|vector\s*db|mcp|atlas|maestro|chatbot|(?:ai|ml|foundation|language)\s+model)\b",
        "cloud_k8s": r"\b(cloud|aws|gcp|azure|k8s|kubernetes|docker|container|iam|s3|bucket|imds|metadata|terraform|iac|zero\s*trust)\b",
        "redteam": r"\b(red\s*team|lateral\s*movement|active\s*directory|kerberos|perimeter|attack\s*path|purple\s*team|breach)\b",
        "blueteam": r"\b(blue\s*team|forensic|incident\s*response|threat\s*hunt|siem|soc|hardening|cis\b|detection|telemetry)\b",
        "code_sast": r"\b(code\s*audit|source\s*code|white[- ]?box|sast|static\s*analysis|secret\s*scan|cve|sbom|dependency|ci/?cd|supply\s*chain|fix\s*vuln)\b",
        "mobile": r"\b(mobile|android|ios|apk|ipa|masvs|flutter|react\s*native)\b",
        "privacy": r"\b(privacy|gdpr|hipaa|pii|linddun|compliance|grc|soc2|pci)\b",
        "waf_ddos": r"\b(waf|ddos|cloudflare|akamai|edge|cdn|cache\s*poison)\b",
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
) -> tuple[str, list[str], list[str], Path]:
    """Return (mode, root_skills, subagent_skills, methodology_path)."""

    all_tags = signals | intents
    has_custom = set(catalog.keys())

    def valid(skill: str) -> bool:
        return skill in has_custom or skill in BUILTIN_SKILLS

    # Determine primary operating mode
    is_tm_focused = (
        "threat_model" in intents
        and "full_vapt" not in intents
        and "blueteam" not in intents
    )
    if is_tm_focused:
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
            scores[skill] = scores.get(skill, 0.0) + pts

    # Always include our Apex Threat Model foundation so every scan builds a deep, structured threat model
    boost("threatmodel/apex_multi_framework_threat_model", 100.0 if mode == "threat_model" else 84.0)
    boost("threatmodel/adversarial_attack_chains_and_chokepoints", 92.0 if mode == "threat_model" else 68.0)

    if mode in ("full_vapt", "targeted_vapt", "code_audit"):
        boost("vapt/enterprise_fp_elimination_and_4tier_triage", 96.0)
        boost("vapt/purple_team_red_blue_zero_gap", 94.0)
        boost("bugbounty/dynamic_tool_chaining_and_artifact_pipeline", 92.0)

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
        boost("appsec/mobile_app_owasp_masvs_audit", 84.0)
        boost("custom/advanced_mobile_and_backend_api_audit", 76.0)

    if "privacy" in all_tags:
        boost("threatmodel/linddun_privacy_and_ai_threat_modeling", 82.0)
        boost("appsec/grc_compliance_and_control_mapping", 72.0)

    if "waf_ddos" in all_tags:
        boost("appsec/waf_ddos_and_edge_hardening", 80.0)

    if "bugbounty" in all_tags:
        boost("bugbounty/bug_bounty_scope_and_recon_methodology", 72.0)
        boost("bugbounty/dynamic_tool_chaining_and_artifact_pipeline", 68.0)
        boost("bugbounty/vulnerability_chaining_and_impact_escalation", 76.0)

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
        if s not in seen and valid(s) and s not in root_skills:
            seen.add(s)
            subagent_skills.append(s)

    return mode, root_skills, subagent_skills[:20], methodology


def _has_web_search_keys() -> tuple[bool, bool]:
    """Return (has_exa, has_perplexity) by checking env and ~/.strix/cli-config.json."""
    cfg_env: dict = {}
    cfg_path = STRIX_DIR / "cli-config.json"
    if cfg_path.is_file():
        try:
            cfg_env = json.loads(cfg_path.read_text(encoding="utf-8", errors="ignore")).get("env", {}) or {}
        except Exception:
            cfg_env = {}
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
) -> str:
    sections: list[str] = []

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
        "2. **Flat Multi-Agent Waves (Depth = 1, 3–4 Parallel Specialists):** ONLY Root Agent calls `create_agent`; subagents never call `create_agent` or `wait_for_user`. NEVER call `stop_agent` to skip an auditor, and NEVER call `finish_scan` with fewer than 4 completed subagents or ANY open TODO.\n"
        "3. **Dual-Account Auth Bootstrap (`C02`):** Whenever self-signup/demo works, register `User A` & `User B` and save tokens/cookies/IDs to `create_note` titled `SHARED AUTH CONTEXT (User A & User B)` so Wave 2+ auditors execute true authenticated cross-user (`User A` → `User B` / `/admin/*`) checks.\n"
        "4. **Mandatory 4-Gate Anti-FP & 4-Tier Separation:** Pass all 4 gates (`2× repro`, `strix-posture-audit --diff` Canary SPA Soft-200 check, server-side impact, counterevidence) before filing `TIER 1: CONFIRMED` (`create_vulnerability_report` with `VERDICT: YES — CONFIRMED LIVE`, Step-by-Step PoC, `poc_script_code`, 8 CVSS metrics, CWE, MITRE ATT&CK + Blue-Team SIEM/WAF/regression fix). Route partial/blocked signals to `[TIER 2: POSSIBLE]`, unverified leads to `[TIER 3: MAYBE]`, hardening to `[TIER 4: INFO]`, and dismissed FPs to `[FALSE POSITIVE ELIMINATED]`.\n"
        "5. **Post-Scan Independent Live Verification & Zero-Gap Closure (`J01`–`J10`):** Spawn `FindingVerifier-Agent` in Stage J to re-test EVERY candidate & finding live (stamping confirmed hits `[LIVE VERIFIED: VALID & AUTHENTIC]`, and exhausting all applicable authorized verification angles before declaring any failed hit `[EXHAUSTED — NOT REPRODUCED / FP]` or `[TIER 2: POSSIBLE]` with all methods tried). Then run `strix-gap-audit /workspace/recon`, reconcile `record_coverage` to 0 gaps, and close every threat via `amend_threat_model`."
    )

    sections.append(
        "# AUTO-SELECTED SKILL & METHODOLOGY ROUTING\n"
        f"- **Detected Mode:** `{mode}`\n"
        f"- **Root Agent Preloaded Skills:** {', '.join(f'`{s}`' for s in root_skills)}\n"
        f"- **Recommended Specialist Subagent Skills (pass via `create_agent` per TODO domain):** "
        f"{', '.join(f'`{s}`' for s in subagent_skills)}\n"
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

    catalog = discover_custom_skills(Path(args.skills_dir).expanduser())
    signals = analyze_targets(targets)
    intents = analyze_instruction(user_instr)
    mode, root_skills, subagent_skills, methodology = select_skills(
        catalog, signals, intents, user_instr, max_skills=args.max_skills
    )

    if args.write_instruction:
        merged = build_merged_instruction(
            user_instr, mode, root_skills, subagent_skills, methodology, desktop_dir=args.desktop_dir
        )
        out_p = Path(args.write_instruction)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(merged, encoding="utf-8")

    print(json.dumps({
        "mode": mode,
        "skills": root_skills,
        "subagent_skills": subagent_skills,
        "signals": sorted(signals),
        "intents": sorted(intents),
        "methodology": str(methodology),
        "catalog_count": len(catalog),
    }))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
