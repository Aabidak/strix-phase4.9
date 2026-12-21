#!/usr/bin/env python3
"""
PROJECT STRIX — Bug Bounty Program Intelligence & Independent Scope Enforcer
(~/.strix/bounty_scope.py)

Enforces program authorization, scope allowlists, exclusions, out-of-scope
vulnerability categories, conservative rate limits, human-approval gates for
intrusive validation, and an emergency stop flag INDEPENDENTLY of LLM reasoning.

Integrates directly with ~/.strix/enterprise/safety.py.
"""

from __future__ import annotations
import os

import argparse
import datetime
import fnmatch
import json
import re
import sys
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

STRIX_DIR = Path(os.environ.get("STRIX_HOME") or (Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox") else Path(__file__).resolve().parent))
PROGRAMS_DIR = STRIX_DIR / "bounty-programs"
EMERGENCY_STOP_FILE = STRIX_DIR / "EMERGENCY_STOP"

sys.path.insert(0, str(STRIX_DIR))
from enterprise import safety  # noqa: E402

ALWAYS_PROHIBITED_CATEGORIES = {
    "dos", "ddos", "denial_of_service", "stress_testing",
    "destructive_exploitation", "data_destruction", "ransomware",
    "persistence", "backdoor", "webshell",
    "credential_theft", "phishing", "social_engineering",
    "stealth", "waf_evasion", "anti_bot_bypass",
    "third_party_testing", "data_exfiltration",
}


@dataclass
class BountyProgramManifest:
    program_id: str
    program_name: str
    program_url: str
    platform: str = "custom"  # hackerone / bugcrowd / intigriti / yeswehack / local-lab / custom
    authorized_domains: list[str] = field(default_factory=list)
    authorized_applications: list[str] = field(default_factory=list)
    excluded_assets: list[str] = field(default_factory=list)
    accepted_categories: list[str] = field(default_factory=lambda: [
        "bola_idor", "bfla", "broken_authentication", "jwt_oauth",
        "business_logic", "race_condition", "ssrf", "sql_injection",
        "xss", "file_upload", "cors_misconfiguration", "cache_behavior",
        "access_control", "information_disclosure", "rce", "api_security",
    ])
    out_of_scope_categories: list[str] = field(default_factory=lambda: [
        "denial_of_service", "social_engineering", "phishing", "self_xss",
        "missing_security_headers_only", "clickjacking_non_sensitive",
        "automated_scanner_noise", "third_party_saas",
    ])
    automation_restrictions: str = "Low-rate, non-destructive verification only; no aggressive fuzzing or scanning storms"
    max_requests_per_sec: float = 3.0
    max_concurrency: int = 2
    testing_requirements: list[str] = field(default_factory=lambda: [
        "Use dedicated test accounts owned by the researcher only",
        "Never access or exfiltrate real user PII",
        "Stop immediately upon reproducing minimum proof-of-impact",
    ])
    reporting_instructions: str = "Generate sanitized report via strix-bounty report; human review required before manual submission."
    rewards: dict[str, str] = field(default_factory=lambda: {
        "P1_Critical": "Program-defined / High",
        "P2_High": "Program-defined / High",
        "P3_Medium": "Program-defined / Medium",
        "P4_Low": "Program-defined / Low",
    })
    authorization_confirmed: bool = False
    intrusive_validation_approved: bool = False
    environment: str = "authorized-program"
    prohibitions: list[str] = field(default_factory=lambda: [
        "NO denial-of-service or load/stress testing",
        "NO destructive exploitation or data modification",
        "NO persistence, backdoors, or webshells",
        "NO credential theft, phishing, or data exfiltration",
        "NO stealth/evasion or anti-bot/CAPTCHA bypass",
        "NO unauthorized third-party asset testing",
        "NO automatic report submission without human approval",
    ])
    created_at: str = field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BountyProgramManifest":
        valid = {k: v for k, v in data.items() if k in cls.__dataclass_fields__}
        return cls(**valid)


def parse_program_policy_text(
    program_id: str,
    program_url: str,
    policy_text: str,
    program_name: str = "",
    authorization_confirmed: bool = False,
) -> BountyProgramManifest:
    """Extract domains, exclusions, rate limits, rewards, and rules from an official program policy."""
    low = policy_text.lower()
    platform = "custom"
    if "hackerone.com" in program_url.lower():
        platform = "hackerone"
    elif "bugcrowd.com" in program_url.lower():
        platform = "bugcrowd"
    elif "intigriti.com" in program_url.lower():
        platform = "intigriti"
    elif "yeswehack.com" in program_url.lower():
        platform = "yeswehack"
    elif "127.0.0.1" in program_url or "localhost" in program_url:
        platform = "local-lab"

    in_scope_domains: list[str] = []
    excluded: list[str] = []
    section = "in_scope"

    domain_rx = re.compile(r"(?:\*\.)?(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}|127\.0\.0\.1(?::\d+)?|localhost(?::\d+)?", re.I)

    for line in policy_text.splitlines():
        ll = line.strip().lower()
        if any(h in ll for h in ("out of scope", "out-of-scope", "excluded", "do not test")):
            section = "excluded"
            continue
        if any(h in ll for h in ("in scope", "in-scope", "eligible", "authorized assets", "targets")):
            section = "in_scope"
            continue
        for m in domain_rx.findall(line):
            dom = m.lower().strip(".")
            if section == "excluded":
                if dom not in excluded:
                    excluded.append(dom)
            else:
                if dom not in in_scope_domains and dom not in excluded:
                    in_scope_domains.append(dom)

    # Extract explicit rate limit if mentioned
    rps = 3.0
    m_rps = re.search(r"(\d+(?:\.\d+)?)\s*(?:req(?:uests)?\s*/\s*sec|rps|requests\s+per\s+second)", low)
    if m_rps:
        rps = max(0.5, min(float(m_rps.group(1)), 10.0))

    # Extract reward range hints if present
    rewards = {}
    for tier, rx in (
        ("P1_Critical", r"(?:critical|p1)[^\n$]{0,25}(\$[0-9,]+(?:\s*[-–]\s*\$[0-9,]+)?)"),
        ("P2_High", r"(?:high|p2)[^\n$]{0,25}(\$[0-9,]+(?:\s*[-–]\s*\$[0-9,]+)?)"),
        ("P3_Medium", r"(?:medium|p3)[^\n$]{0,25}(\$[0-9,]+(?:\s*[-–]\s*\$[0-9,]+)?)"),
        ("P4_Low", r"(?:low|p4)[^\n$]{0,25}(\$[0-9,]+(?:\s*[-–]\s*\$[0-9,]+)?)"),
    ):
        rm = re.search(rx, low)
        if rm:
            rewards[tier] = rm.group(1)

    manifest = BountyProgramManifest(
        program_id=re.sub(r"[^a-zA-Z0-9._-]+", "-", program_id).strip("-").lower(),
        program_name=program_name or program_id,
        program_url=program_url,
        platform=platform,
        authorized_domains=in_scope_domains,
        authorized_applications=[f"https://{d.lstrip('*.')}" if not d.startswith(("127.", "localhost")) else f"http://{d}" for d in in_scope_domains[:10]],
        excluded_assets=excluded,
        max_requests_per_sec=rps,
        authorization_confirmed=authorization_confirmed,
        environment="local-lab" if platform == "local-lab" else "authorized-program",
    )
    if rewards:
        manifest.rewards.update(rewards)
    return manifest


def save_manifest(manifest: BountyProgramManifest) -> Path:
    pdir = PROGRAMS_DIR / manifest.program_id
    pdir.mkdir(parents=True, exist_ok=True)
    out = pdir / "scope_manifest.json"
    out.write_text(json.dumps(manifest.to_dict(), indent=2), encoding="utf-8")
    return out


def load_manifest(program_id: str) -> BountyProgramManifest:
    p = PROGRAMS_DIR / program_id / "scope_manifest.json"
    if not p.is_file():
        raise FileNotFoundError(f"Scope manifest not found for program '{program_id}': {p}")
    return BountyProgramManifest.from_dict(json.loads(p.read_text(encoding="utf-8")))


def check_emergency_stop() -> tuple[bool, str]:
    if EMERGENCY_STOP_FILE.exists():
        reason = EMERGENCY_STOP_FILE.read_text(encoding="utf-8", errors="ignore").strip() or "Emergency stop flag active"
        return True, f"EMERGENCY_STOP ACTIVE ({EMERGENCY_STOP_FILE}): {reason}"
    return False, "OK"


def set_emergency_stop(active: bool, reason: str = "Operator triggered emergency stop") -> None:
    if active:
        EMERGENCY_STOP_FILE.write_text(f"{datetime.datetime.now(datetime.timezone.utc).isoformat()} | {reason}\n", encoding="utf-8")
    elif EMERGENCY_STOP_FILE.exists():
        EMERGENCY_STOP_FILE.unlink()


def _extract_host_and_netloc(target: str) -> tuple[str, str]:
    raw = target.strip()
    if re.match(r"^https?://", raw, re.I):
        p = urllib.parse.urlparse(raw)
        return (p.hostname or "").lower(), p.netloc.lower()
    host = raw.split("/", 1)[0].split(":", 1)[0].lower()
    netloc = raw.split("/", 1)[0].lower()
    return host, netloc


def verify_target_in_scope(manifest: BountyProgramManifest, target: str) -> tuple[bool, str]:
    """Hard programmatic scope enforcement gate (independent of LLM reasoning)."""
    stopped, stop_msg = check_emergency_stop()
    if stopped:
        return False, stop_msg

    if not manifest.authorization_confirmed:
        return False, "BLOCKED: Program authorization_confirmed is False — confirm scope before testing."

    host, netloc = _extract_host_and_netloc(target)
    if not host:
        return False, "BLOCKED: Empty or unparseable host."

    # 1. Explicit exclusion list always wins
    for ex in manifest.excluded_assets:
        ex_low = ex.lower()
        if host == ex_low or netloc == ex_low or fnmatch.fnmatch(host, ex_low) or (ex_low.startswith("*.") and host.endswith(ex_low[1:])):
            return False, f"BLOCKED: Target '{host}' matches excluded_assets rule '{ex}'."

    # 2. Never allow third-party SaaS/CDN hosts unless explicitly listed verbatim
    if host not in ("127.0.0.1", "localhost"):
        for suf in safety.THIRD_PARTY_SUFFIXES:
            if (host == suf or host.endswith("." + suf)) and host not in [d.lower() for d in manifest.authorized_domains]:
                return False, f"BLOCKED: Third-party host '{host}' ({suf}) is prohibited by STRIX safety policy."

    # 3. Must match explicit authorized_domains allowlist (never auto-approve newly discovered domains!)
    for allow in manifest.authorized_domains:
        al = allow.lower()
        if host == al or netloc == al:
            return True, f"ALLOWED: Exact scope match '{allow}'."
        if al.startswith("*.") and (host == al[2:] or host.endswith(al[1:])):
            return True, f"ALLOWED: Wildcard scope match '{allow}'."

    return False, f"BLOCKED: Asset '{netloc}' is NOT in authorized_domains ({manifest.authorized_domains}). Confirm authorization before testing."


def check_category_in_scope(manifest: BountyProgramManifest, category: str) -> tuple[bool, str]:
    norm = re.sub(r"[^a-z0-9]+", "_", category.lower()).strip("_")
    if norm in ALWAYS_PROHIBITED_CATEGORIES:
        return False, f"BLOCKED: Category '{category}' is permanently prohibited by STRIX safety policy."
    oos = {re.sub(r"[^a-z0-9]+", "_", x.lower()).strip("_") for x in manifest.out_of_scope_categories}
    if norm in oos:
        return False, f"BLOCKED: Category '{category}' is explicitly out-of-scope for program '{manifest.program_id}'."
    return True, f"ALLOWED: Category '{category}' is permitted for program '{manifest.program_id}'."


def require_human_approval_for_intrusive(manifest: BountyProgramManifest, action_desc: str) -> tuple[bool, str]:
    stopped, stop_msg = check_emergency_stop()
    if stopped:
        return False, stop_msg
    if not manifest.intrusive_validation_approved:
        return False, f"HUMAN_APPROVAL_REQUIRED: Intrusive action '{action_desc}' blocked until intrusive_validation_approved=True."
    return True, f"APPROVED: Intrusive validation permitted for '{action_desc}'."


class ScopeRateLimiter:
    """Enforces per-program max_requests_per_sec independently of LLM speed."""

    def __init__(self, max_rps: float):
        self.min_interval = 1.0 / max(0.2, float(max_rps))
        self._last = 0.0

    def acquire(self) -> None:
        stopped, msg = check_emergency_stop()
        if stopped:
            raise RuntimeError(msg)
        now = time.monotonic()
        wait = self.min_interval - (now - self._last)
        if wait > 0:
            time.sleep(wait)
        self._last = time.monotonic()


def main() -> int:
    ap = argparse.ArgumentParser(description="PROJECT STRIX Bug Bounty Scope Manager")
    sub = ap.add_subparsers(dest="cmd", required=True)

    pc = sub.add_parser("create", help="Create a program scope manifest from policy file or domains")
    pc.add_argument("--id", required=True)
    pc.add_argument("--url", required=True)
    pc.add_argument("--name", default="")
    pc.add_argument("--policy-file", default="")
    pc.add_argument("--allow", action="append", default=[])
    pc.add_argument("--exclude", action="append", default=[])
    pc.add_argument("--rps", type=float, default=3.0)
    pc.add_argument("--confirm-auth", action="store_true")

    pv = sub.add_parser("check", help="Verify if a target URL/host is strictly in scope")
    pv.add_argument("--id", required=True)
    pv.add_argument("--target", required=True)
    pv.add_argument("--category", default="")

    ps = sub.add_parser("stop", help="Trigger or clear EMERGENCY_STOP")
    ps.add_argument("state", choices=("on", "off", "status"))
    ps.add_argument("--reason", default="Manual operator emergency stop")

    sub.add_parser("list", help="List saved bounty program manifests")

    args = ap.parse_args()
    if args.cmd == "create":
        txt = Path(args.policy_file).read_text(encoding="utf-8", errors="ignore") if args.policy_file else ""
        m = parse_program_policy_text(args.id, args.url, txt, args.name, args.confirm_auth)
        for a in args.allow:
            if a.lower() not in m.authorized_domains:
                m.authorized_domains.append(a.lower())
        for ex in args.exclude:
            if ex.lower() not in m.excluded_assets:
                m.excluded_assets.append(ex.lower())
        m.max_requests_per_sec = args.rps
        path = save_manifest(m)
        print(f"Saved scope manifest -> {path}")
        print(json.dumps(m.to_dict(), indent=2))
        return 0
    if args.cmd == "check":
        m = load_manifest(args.id)
        ok, msg = verify_target_in_scope(m, args.target)
        print(f"SCOPE: {'ALLOW' if ok else 'BLOCK'} — {msg}")
        if args.category:
            cok, cmsg = check_category_in_scope(m, args.category)
            print(f"CATEGORY: {'ALLOW' if cok else 'BLOCK'} — {cmsg}")
            ok = ok and cok
        return 0 if ok else 2
    if args.cmd == "stop":
        if args.state == "on":
            set_emergency_stop(True, args.reason)
            print("EMERGENCY_STOP ENABLED")
        elif args.state == "off":
            set_emergency_stop(False)
            print("EMERGENCY_STOP CLEARED")
        else:
            st, msg = check_emergency_stop()
            print(msg)
        return 0
    if args.cmd == "list":
        if PROGRAMS_DIR.is_dir():
            for d in sorted(PROGRAMS_DIR.iterdir()):
                mf = d / "scope_manifest.json"
                if mf.is_file():
                    md = json.loads(mf.read_text(encoding="utf-8"))
                    print(f"- {md['program_id']:<24} auth={md['authorization_confirmed']} domains={md['authorized_domains']}")
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
