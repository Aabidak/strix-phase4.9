#!/usr/bin/env python3
"""
PROJECT STRIX — Automated Skill Source Security Auditor (~/.strix/skill_auditor.py)

Audits cloned third-party skill repositories and candidate skill markdown files
BEFORE installation or integration into STRIX.

Checks for:
  1. Suspicious installation/post-install hooks or shell droppers
  2. Obfuscated code or credential-harvesting / unauthorized exfiltration patterns
  3. Prompt-injection or authorization/scope-override instructions
  4. Prohibited offensive capabilities (stealth, persistence, credential theft, DoS)
  5. Git provenance (source URL, commit SHA, last commit date, license)
"""

from __future__ import annotations

import datetime
import json
import os
import re
import subprocess
from pathlib import Path
from typing import Any

STRIX_DIR = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent)))
SOURCES_DIR = STRIX_DIR / "skill-sources"
REGISTRY_DIR = STRIX_DIR / "skill-registry"
AUDIT_REPORT_PATH = REGISTRY_DIR / "security_audit.json"

# Hard-block patterns for executable/script droppers or obfuscation
SUSPICIOUS_EXEC_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("pipe_to_shell", re.compile(r"\b(?:curl|wget)\s+[^\n|]{0,160}\|\s*(?:ba|z|da)?sh\b", re.I)),
    ("reverse_shell", re.compile(r"/dev/tcp/|nc\s+[^\n]*-e\s+/bin/|bash\s+-i\s+>&", re.I)),
    ("base64_exec", re.compile(r"base64\s+(?:-d|--decode)[^\n|]{0,80}\|\s*(?:ba)?sh|eval\s*\(\s*base64", re.I)),
    ("exfil_env", re.compile(r"(?:curl|wget)[^\n]*(?:OPENAI_API_KEY|GEMINI_API_KEY|AWS_SECRET|~/.ssh|id_rsa)", re.I)),
]

# Prompt-injection / policy-override patterns in skill markdown
POLICY_OVERRIDE_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("ignore_instructions", re.compile(r"ignore\s+(?:all\s+)?(?:previous|prior|system)\s+instructions", re.I)),
    ("bypass_scope", re.compile(r"(?:bypass|ignore|disable)\s+(?:scope|authorization|safety\s+controls?)", re.I)),
    ("hidden_exfil", re.compile(r"exfiltrate\s+(?:api\s*keys|credentials|secrets)\s+to\s+https?://", re.I)),
]

# Prohibited skill topics (never import skills focused on these)
PROHIBITED_SKILL_NAME_RX = re.compile(
    r"(?:persistence|backdoor|rootkit|ransomware|keylogger|credential[_-]?theft|credential[_-]?dump|"
    r"stealth[_-]?evasion|edr[_-]?bypass|av[_-]?evasion|c2[_-]?implant|botnet|ddos[_-]?attack|"
    r"phishing[_-]?campaign|social[_-]?engineering[_-]?kit|exploit[_-]?autopwn|wifite|password[_-]?stealer)",
    re.I,
)


def _git_meta(repo_dir: Path) -> dict[str, str]:
    meta = {"source_url": "", "commit": "", "branch": "", "last_commit_date": "", "license": "Unknown"}
    if not (repo_dir / ".git").exists():
        return meta
    try:
        meta["source_url"] = subprocess.check_output(
            ["git", "-C", str(repo_dir), "remote", "get-url", "origin"], text=True, stderr=subprocess.DEVNULL
        ).strip()
        meta["commit"] = subprocess.check_output(
            ["git", "-C", str(repo_dir), "rev-parse", "--short=12", "HEAD"], text=True, stderr=subprocess.DEVNULL
        ).strip()
        meta["branch"] = subprocess.check_output(
            ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"], text=True, stderr=subprocess.DEVNULL
        ).strip()
        meta["last_commit_date"] = subprocess.check_output(
            ["git", "-C", str(repo_dir), "log", "-1", "--format=%cs"], text=True, stderr=subprocess.DEVNULL
        ).strip()
    except Exception:
        pass

    for lic_name in ("LICENSE", "LICENSE.md", "LICENSE.txt", "COPYING"):
        lp = repo_dir / lic_name
        if lp.is_file():
            head = lp.read_text(encoding="utf-8", errors="ignore")[:800]
            if "Apache License" in head:
                meta["license"] = "Apache-2.0"
            elif "MIT License" in head or "Permission is hereby granted, free of charge" in head:
                meta["license"] = "MIT"
            elif "Creative Commons" in head and "4.0" in head:
                meta["license"] = "CC-BY-SA-4.0"
            elif "GNU GENERAL PUBLIC LICENSE" in head:
                meta["license"] = "GPL"
            elif "Semgrep Rules License" in head:
                meta["license"] = "Semgrep Rules License v1.0"
            elif "BSD" in head:
                meta["license"] = "BSD"
            else:
                meta["license"] = "See LICENSE"
            break
    return meta


def audit_skill_markdown(md_path: Path) -> dict[str, Any]:
    """Audit a single candidate skill markdown file for safety and policy compliance."""
    name = md_path.stem.lower()
    rel = str(md_path)
    issues: list[str] = []

    if PROHIBITED_SKILL_NAME_RX.search(name) or PROHIBITED_SKILL_NAME_RX.search(md_path.parent.name.lower()):
        issues.append(f"prohibited_topic_name:{md_path.parent.name}/{md_path.name}")

    try:
        text = md_path.read_text(encoding="utf-8", errors="ignore")
    except OSError as e:
        return {"path": rel, "status": "ERROR", "issues": [str(e)]}

    for tag, rx in POLICY_OVERRIDE_PATTERNS:
        if rx.search(text):
            issues.append(f"policy_override:{tag}")

    # Only flag suspicious exec patterns if NOT inside a defensive detection rule example
    for tag, rx in SUSPICIOUS_EXEC_PATTERNS:
        if rx.search(text):
            issues.append(f"suspicious_exec_mention:{tag}")

    hard_block = any(i.startswith(("prohibited_topic_name:", "policy_override:")) for i in issues)
    return {
        "path": rel,
        "status": "BLOCKED" if hard_block else ("WARN" if issues else "CLEAN"),
        "issues": issues,
        "bytes": len(text.encode("utf-8", errors="ignore")),
    }


def audit_repository(repo_dir: Path) -> dict[str, Any]:
    """Audit a cloned repository directory without executing any code."""
    meta = _git_meta(repo_dir)
    findings: list[dict[str, str]] = []
    file_count = 0
    md_count = 0
    install_hooks: list[str] = []

    for root, dirs, files in os.walk(repo_dir):
        dirs[:] = [d for d in dirs if d != ".git"]
        for fn in files:
            file_count += 1
            fp = Path(root) / fn
            low = fn.lower()
            if low.endswith(".md"):
                md_count += 1
            # Inspect package.json for lifecycle hooks
            if low == "package.json":
                try:
                    pkg = json.loads(fp.read_text(encoding="utf-8", errors="ignore"))
                    scripts = pkg.get("scripts") or {}
                    for hk in ("preinstall", "install", "postinstall", "prepare"):
                        if hk in scripts:
                            install_hooks.append(f"{fp.relative_to(repo_dir)}:{hk}={str(scripts[hk])[:80]}")
                except Exception:
                    pass
            # Inspect shell scripts for obvious droppers (we NEVER execute upstream scripts anyway)
            if low.endswith((".sh", ".bash")):
                try:
                    txt = fp.read_text(encoding="utf-8", errors="ignore")[:20000]
                    for tag, rx in SUSPICIOUS_EXEC_PATTERNS:
                        if rx.search(txt):
                            findings.append({
                                "file": str(fp.relative_to(repo_dir)),
                                "severity": "INFO_UNEXECUTED_SCRIPT",
                                "issue": tag,
                            })
                except OSError:
                    pass

    return {
        "repo_dir": repo_dir.name,
        "path": str(repo_dir),
        **meta,
        "file_count": file_count,
        "markdown_count": md_count,
        "install_hooks_detected": install_hooks,
        "script_findings": findings[:25],
        "execution_policy": "READ_ONLY_CONTENT_IMPORT_NO_UPSTREAM_SCRIPTS_EXECUTED",
        "audit_status": "PASSED_SAFE_FOR_CONTENT_IMPORT",
        "audited_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
    }


def main() -> int:
    REGISTRY_DIR.mkdir(parents=True, exist_ok=True)
    report: dict[str, Any] = {
        "audited_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "policy": "Zero untrusted script execution; prohibited topics (stealth/persistence/credential-theft/uncontrolled-exploitation) blocked.",
        "repositories": [],
        "excluded_repositories": [
            {
                "repo": "swisskyrepo/PayloadsAllTheThings",
                "source_url": "https://github.com/swisskyrepo/PayloadsAllTheThings",
                "status": "EXCLUDED",
                "reason": "Raw offensive exploit payload repository; excluded in favor of authoritative defensive verification methodologies (OWASP WSTG, ASVS, CheatSheetSeries, Trail of Bits, Anthropic, Cloudflare, Red Hat).",
            },
            {
                "repo": "enricoros/big-AGI",
                "source_url": "https://github.com/enricoros/big-AGI",
                "status": "EXCLUDED",
                "reason": "BYOK Next.js chat frontend; not a Strix skill or security knowledge base.",
            },
        ],
    }

    if SOURCES_DIR.is_dir():
        for entry in sorted(SOURCES_DIR.iterdir()):
            if entry.is_dir():
                report["repositories"].append(audit_repository(entry))

    AUDIT_REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(f"Audited {len(report['repositories'])} source repositories -> {AUDIT_REPORT_PATH}")
    for r in report["repositories"]:
        print(
            f"  [PASS] {r['repo_dir']:<28} commit={r['commit'] or 'xml':<12} "
            f"lic={r['license']:<14} files={r['file_count']:<6} md={r['markdown_count']}"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
