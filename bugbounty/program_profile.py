#!/usr/bin/env python3
"""
PROJECT STRIX — Program-Specific Bug Bounty Intelligence & Strict Scope Gatekeeper
(~/.strix/bugbounty/program_profile.py)

Maintains structured program profiles under ~/.strix/bugbounty/programs/<slug>.json
with all 12 required governance fields, official Bugcrowd VRT priority & CWE lookups,
and strict scope verification so recon-discovered assets are NEVER assumed in-scope.
"""

from __future__ import annotations
import os

import datetime
import fnmatch
import hashlib
import json
import re
import sys
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

STRIX_DIR = Path(os.environ.get("STRIX_HOME") or (Path(__file__).resolve().parent.parent if Path(__file__).resolve().parent.name in ("ctf","nexus","enterprise","bugbounty","bin","sandbox") else Path(__file__).resolve().parent))
BB_DIR = STRIX_DIR / "bugbounty"
PROGRAMS_DIR = BB_DIR / "programs"
VRT_DIR = STRIX_DIR / "skill-sources" / "bugcrowd-vrt"
VRT_JSON = VRT_DIR / "vulnerability-rating-taxonomy.json"
VRT_CWE_JSON = VRT_DIR / "mappings" / "cwe" / "cwe.json"

sys.path.insert(0, str(STRIX_DIR))


def slugify(name: str) -> str:
    s = re.sub(r"[^a-z0-9]+", "-", (name or "program").lower()).strip("-")
    return s or "program"


def _normalize_host(raw: str) -> tuple[str, str]:
    """Return (hostname_lower, path) from a URL or bare domain/wildcard."""
    val = (raw or "").strip()
    if not val:
        return "", ""
    if "://" in val:
        p = urlparse(val)
        host = (p.hostname or "").lower().rstrip(".")
        return host, p.path or "/"
    # Strip trailing slash/path if bare host/path
    parts = val.split("/", 1)
    host = parts[0].split(":", 1)[0].lower().rstrip(".")
    path = ("/" + parts[1]) if len(parts) > 1 else ""
    return host, path


def _host_matches_pattern(host: str, pattern: str) -> bool:
    """Match a hostname against an exact domain or wildcard rule (*.example.com)."""
    h = (host or "").lower().rstrip(".")
    p_host, _ = _normalize_host(pattern)
    if not h or not p_host:
        return False
    if p_host.startswith("*."):
        base = p_host[2:]
        # Wildcard *.example.com matches subdomains of example.com (and NOT evil-example.com)
        return h.endswith("." + base) and len(h) > len(base) + 1
    if "*" in p_host:
        return fnmatch.fnmatch(h, p_host)
    return h == p_host


@dataclass
class ProgramProfile:
    program_name: str
    slug: str
    official_url: str
    platform: str = "direct"  # hackerone | bugcrowd | intigriti | yeswehack | direct
    authorized_domains: list[str] = field(default_factory=list)
    authorized_applications: list[str] = field(default_factory=list)
    excluded_assets: list[str] = field(default_factory=list)
    accepted_categories: list[str] = field(default_factory=list)
    out_of_scope_categories: list[str] = field(default_factory=list)
    testing_restrictions: list[str] = field(default_factory=list)
    rate_limits: dict[str, Any] = field(default_factory=lambda: {
        "max_requests_per_second": 5,
        "max_concurrency": 2,
        "custom_header": "",
    })
    automation_policy: str = "limited_rate_controlled"  # allowed | limited_rate_controlled | manual_only
    reporting_requirements: dict[str, Any] = field(default_factory=lambda: {
        "format": "markdown",
        "requires_poc": True,
        "requires_impact": True,
        "requires_remediation": True,
        "requires_sanitized_evidence": True,
        "severity_scale": "CVSS v3.1 + Bugcrowd VRT",
        "auto_submit_allowed": False,
    })
    reward_information: dict[str, Any] = field(default_factory=lambda: {
        "published": False,
        "currency": "USD",
        "P1_Critical": "TBD",
        "P2_High": "TBD",
        "P3_Medium": "TBD",
        "P4_Low": "TBD",
    })
    created_at: str = field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    updated_at: str = field(default_factory=lambda: datetime.datetime.now(datetime.timezone.utc).isoformat())
    notes: str = ""
    authorization_reference: str = ""
    authorized_by: str = ""
    environment: str = "bug-bounty-program"
    authorization_confirmed: bool = True
    valid_until: str = ""  # Optional ISO-8601 UTC expiry timestamp; fail-closed if expired
    authorization_audit_log: list[dict[str, Any]] = field(default_factory=list)

    def is_expired(self, *, now_utc: datetime.datetime | None = None) -> tuple[bool, str]:
        """Return (expired_bool, reason). Backward compatible: empty valid_until does not expire."""
        vu = str(self.valid_until or "").strip()
        if not vu:
            return False, ""
        try:
            iso = vu[:-1] + "+00:00" if vu.endswith("Z") else vu
            exp = datetime.datetime.fromisoformat(iso)
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=datetime.timezone.utc)
            now = now_utc or datetime.datetime.now(datetime.timezone.utc)
            if now >= exp.astimezone(datetime.timezone.utc):
                return True, f"Engagement authorization expired at {vu}"
            return False, ""
        except Exception:
            # Fail-closed on malformed expiry timestamp
            return True, f"Malformed valid_until timestamp (fail-closed): {vu}"

    def scope_sha256(self) -> str:
        payload = {
            "slug": self.slug,
            "authorization_reference": self.authorization_reference,
            "authorized_by": self.authorized_by,
            "authorization_confirmed": bool(self.authorization_confirmed),
            "authorized_domains": sorted({d.strip().lower() for d in self.authorized_domains if d.strip()}),
            "authorized_applications": sorted({a.strip().lower() for a in self.authorized_applications if a.strip()}),
            "excluded_assets": sorted({e.strip().lower() for e in self.excluded_assets if e.strip()}),
        }
        if str(self.valid_until or "").strip():
            payload["valid_until"] = str(self.valid_until).strip()
        return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()

    def update_authorization(
        self,
        *,
        actor: str,
        reason: str,
        authorization_reference: str = "",
        authorized_by: str = "",
        environment: str = "",
        add_domains: list[str] | None = None,
        remove_domains: list[str] | None = None,
        add_applications: list[str] | None = None,
        remove_applications: list[str] | None = None,
        add_exclusions: list[str] | None = None,
        remove_exclusions: list[str] | None = None,
        authorization_confirmed: bool | None = None,
    ) -> Path:
        """Explicit, auditable scope or authorization update for a persistent engagement."""
        if not str(actor or "").strip() or not str(reason or "").strip():
            raise ValueError("Explicit actor and reason are required for an auditable authorization update.")
        prev_hash = self.scope_sha256()
        if authorization_reference:
            self.authorization_reference = authorization_reference.strip()
        if authorized_by:
            self.authorized_by = authorized_by.strip()
        if environment:
            self.environment = environment.strip()
        if authorization_confirmed is not None:
            self.authorization_confirmed = bool(authorization_confirmed)

        added_d: list[str] = []
        for d in (add_domains or []):
            dc = d.strip()
            if dc and dc not in self.authorized_domains:
                self.authorized_domains.append(dc)
                added_d.append(dc)
        removed_d = [d.strip() for d in (remove_domains or []) if d.strip() in self.authorized_domains]
        if removed_d:
            self.authorized_domains = [d for d in self.authorized_domains if d not in removed_d]

        added_a: list[str] = []
        for a in (add_applications or []):
            ac = a.strip()
            if ac and ac not in self.authorized_applications:
                self.authorized_applications.append(ac)
                added_a.append(ac)
        removed_a = [a.strip() for a in (remove_applications or []) if a.strip() in self.authorized_applications]
        if removed_a:
            self.authorized_applications = [a for a in self.authorized_applications if a not in removed_a]

        added_e: list[str] = []
        for e in (add_exclusions or []):
            ec = e.strip()
            if ec and ec not in self.excluded_assets:
                self.excluded_assets.append(ec)
                added_e.append(ec)
        removed_e = [e.strip() for e in (remove_exclusions or []) if e.strip() in self.excluded_assets]
        if removed_e:
            self.excluded_assets = [e for e in self.excluded_assets if e not in removed_e]

        new_hash = self.scope_sha256()
        self.authorization_audit_log.append({
            "timestamp": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "action": "explicit_authorization_scope_update",
            "actor": actor.strip(),
            "reason": reason.strip(),
            "authorization_reference": self.authorization_reference,
            "added_domains": added_d,
            "removed_domains": removed_d,
            "added_applications": added_a,
            "removed_applications": removed_a,
            "added_exclusions": added_e,
            "removed_exclusions": removed_e,
            "prev_scope_sha256": prev_hash,
            "new_scope_sha256": new_hash,
        })
        return self.save()

    def save(self) -> Path:
        PROGRAMS_DIR.mkdir(parents=True, exist_ok=True)
        self.updated_at = datetime.datetime.now(datetime.timezone.utc).isoformat()
        # Hard-enforce manual approval lock
        self.reporting_requirements["auto_submit_allowed"] = False
        out = PROGRAMS_DIR / f"{self.slug}.json"
        out.write_text(json.dumps(asdict(self), indent=2), encoding="utf-8")
        return out

    @classmethod
    def load(cls, slug_or_path: str) -> "ProgramProfile":
        p = Path(slug_or_path)
        if not p.is_file():
            p = PROGRAMS_DIR / f"{slugify(slug_or_path)}.json"
        if p.is_file():
            data = json.loads(p.read_text(encoding="utf-8"))
            valid_keys = {f.name for f in fields(cls)}
            filtered = {k: v for k, v in data.items() if k in valid_keys}
            return cls(**filtered)
        # Seamless bridge to legacy Session-2A profiles (~/.strix/bounty-programs/<slug>/scope_manifest.json)
        legacy = STRIX_DIR / "bounty-programs" / slugify(slug_or_path) / "scope_manifest.json"
        if legacy.is_file():
            raw = json.loads(legacy.read_text(encoding="utf-8"))
            return cls(
                program_name=raw.get("program_name") or slug_or_path,
                slug=slugify(raw.get("program_id") or slug_or_path),
                official_url=raw.get("program_url") or "",
                platform=raw.get("platform") or "direct",
                authorized_domains=list(raw.get("authorized_domains") or []),
                authorized_applications=list(raw.get("authorized_applications") or []),
                excluded_assets=list(raw.get("excluded_assets") or []),
                accepted_categories=list(raw.get("accepted_categories") or []),
                out_of_scope_categories=list(raw.get("out_of_scope_categories") or []),
                testing_restrictions=list(raw.get("testing_requirements") or []),
                rate_limits={
                    "max_requests_per_second": int(float(raw.get("max_requests_per_sec") or 5)),
                    "max_concurrency": int(raw.get("max_concurrency") or 2),
                    "custom_header": "",
                },
                automation_policy=str(raw.get("automation_restrictions") or "limited_rate_controlled"),
                notes="Loaded via legacy ~/.strix/bounty-programs/ compatibility bridge.",
            )
        raise FileNotFoundError(f"Bug bounty program profile not found: {slug_or_path}")

    def validate_asset(self, target: str) -> dict[str, Any]:
        """Strictly validate a host, URL, or application against official scope & exclusions.
        Exclusions ALWAYS take precedence. Unlisted recon assets are NEVER assumed in-scope.
        Expired engagements fail closed."""
        raw = (target or "").strip()
        host, path = _normalize_host(raw)
        exp_flag, exp_why = self.is_expired()
        if exp_flag:
            return {
                "target": raw,
                "host": host,
                "decision": "OUT_OF_SCOPE_AUTHORIZATION_EXPIRED",
                "in_scope": False,
                "reason": exp_why,
            }
        if not host:
            return {
                "target": raw,
                "host": "",
                "decision": "OUT_OF_SCOPE_INVALID",
                "in_scope": False,
                "reason": "Empty or unparseable host/URL.",
            }

        # 1. Check exclusions FIRST (highest precedence)
        for ex in self.excluded_assets:
            ex_host, ex_path = _normalize_host(ex)
            if _host_matches_pattern(host, ex):
                if not ex_path or ex_path == "/" or path.startswith(ex_path):
                    return {
                        "target": raw,
                        "host": host,
                        "decision": "OUT_OF_SCOPE_EXCLUDED",
                        "in_scope": False,
                        "matched_rule": ex,
                        "reason": f"Explicitly excluded by program rule: {ex}",
                    }

        # 2. Check authorized_domains & authorized_applications
        for rule in list(self.authorized_domains) + list(self.authorized_applications):
            r_host, r_path = _normalize_host(rule)
            if _host_matches_pattern(host, rule):
                if not r_path or r_path == "/" or path.startswith(r_path):
                    return {
                        "target": raw,
                        "host": host,
                        "decision": "IN_SCOPE",
                        "in_scope": True,
                        "matched_rule": rule,
                        "reason": f"Matched authorized scope rule: {rule}",
                    }

        return {
            "target": raw,
            "host": host,
            "decision": "OUT_OF_SCOPE_UNLISTED",
            "in_scope": False,
            "matched_rule": None,
            "reason": "Asset NOT listed in official program scope. Never assume recon-discovered assets are authorized.",
        }

    def validate_category(self, category: str) -> dict[str, Any]:
        """Check whether a vulnerability category is accepted or out-of-scope for this program."""
        low = (category or "").strip().lower()
        for oos in self.out_of_scope_categories:
            if oos.lower() in low or low in oos.lower():
                return {
                    "category": category,
                    "accepted": False,
                    "matched_rule": oos,
                    "reason": f"Matches program out-of-scope category: {oos}",
                }
        if not self.accepted_categories:
            return {
                "category": category,
                "accepted": True,
                "matched_rule": "(default-accepted)",
                "reason": "Not excluded by out-of-scope category list.",
            }
        for acc in self.accepted_categories:
            if acc.lower() in low or low in acc.lower():
                return {
                    "category": category,
                    "accepted": True,
                    "matched_rule": acc,
                    "reason": f"Explicitly accepted vulnerability category: {acc}",
                }
        return {
            "category": category,
            "accepted": False,
            "matched_rule": None,
            "reason": "Category not listed in program accepted_categories; verify program brief before testing/reporting.",
        }

    def filter_recon_assets(self, candidates: list[str]) -> dict[str, list[dict[str, Any]]]:
        """Partition recon-discovered assets into strictly in_scope vs rejected."""
        in_scope: list[dict[str, Any]] = []
        rejected: list[dict[str, Any]] = []
        seen: set[str] = set()
        for item in candidates:
            key = item.strip().lower()
            if not key or key in seen:
                continue
            seen.add(key)
            res = self.validate_asset(item)
            if res["in_scope"]:
                in_scope.append(res)
            else:
                rejected.append(res)
        return {"in_scope": in_scope, "rejected": rejected}

    def to_prompt_brief(self) -> str:
        """Render an authoritative scope & rules header injected into Strix Bug Bounty mode."""
        rl = self.rate_limits or {}
        lines = [
            f"# AUTHORIZED BUG BOUNTY PROGRAM PROFILE: {self.program_name}",
            f"- **Official Program URL:** {self.official_url}",
            f"- **Platform:** `{self.platform}` | **Profile Slug:** `{self.slug}`",
            f"- **Authorized Domains:** {', '.join(f'`{d}`' for d in self.authorized_domains) or '(none)'}",
            f"- **Authorized Applications:** {', '.join(f'`{a}`' for a in self.authorized_applications) or '(none)'}",
            f"- **STRICTLY EXCLUDED ASSETS (NEVER TOUCH):** {', '.join(f'`{e}`' for e in self.excluded_assets) or '(none)'}",
            f"- **Accepted Vulnerability Categories:** {', '.join(self.accepted_categories) or 'Per program brief'}",
            f"- **Out-of-Scope Vulnerability Categories (DO NOT REPORT):** {', '.join(self.out_of_scope_categories) or '(none)'}",
            f"- **Testing Restrictions:** {'; '.join(self.testing_restrictions) or 'Non-destructive validation only; no DoS/social engineering'}",
            f"- **Rate Limits:** max `{rl.get('max_requests_per_second', 5)}` req/s, max concurrency `{rl.get('max_concurrency', 2)}`"
            + (f", custom header `{rl.get('custom_header')}`" if rl.get("custom_header") else ""),
            f"- **Automation Policy:** `{self.automation_policy}`",
            f"- **Reporting Requirements:** `{self.reporting_requirements.get('severity_scale', 'CVSS v3.1 + Bugcrowd VRT')}` | Auto-Submit: **DISABLED (Human Approval Mandatory)**",
            "- **HARD SCOPE RULE:** Never assume any subdomain, API host, or third-party integration discovered during recon is automatically in scope. Validate every candidate with `strix-bounty program check-scope` before active testing.",
        ]
        return "\n".join(lines)

    def to_enterprise_scope_manifest(self) -> dict[str, Any]:
        """Export a dictionary compatible with ~/.strix/enterprise/safety.py ScopeManifest."""
        return {
            "program_name": self.program_name,
            "authorization_reference": self.official_url,
            "allowed_domains": list(self.authorized_domains),
            "allowed_applications": list(self.authorized_applications),
            "excluded_assets": list(self.excluded_assets),
            "max_requests_per_second": int((self.rate_limits or {}).get("max_requests_per_second", 5)),
            "max_concurrency": int((self.rate_limits or {}).get("max_concurrency", 2)),
            "automation_policy": self.automation_policy,
        }


def _extract_root_domain(host: str) -> str:
    h = (host or "").strip().lower().rstrip(".")
    if not h or h == "localhost":
        return h
    parts = [pt for pt in h.split(".") if pt]
    if len(parts) >= 3 and parts[-2] in ("co", "com", "org", "net", "gov", "edu", "ac") and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return h


def list_persistent_engagements() -> list[ProgramProfile]:
    """Load ONLY authoritative persistent engagement configs from ~/.strix/bugbounty/programs/*.json."""
    out: list[ProgramProfile] = []
    if PROGRAMS_DIR.is_dir():
        for f in sorted(PROGRAMS_DIR.glob("*.json")):
            try:
                out.append(ProgramProfile.load(str(f)))
            except Exception:
                continue
    return out


def find_matching_engagement(target: str) -> dict[str, Any]:
    """
    Deterministically resolve a target against persistent engagement configurations
    in ~/.strix/bugbounty/programs/*.json WITHOUT interactive prompts.

    Precedence:
      1. Explicit exclusion match (`OUT_OF_SCOPE_EXCLUDED`) -> returns status='excluded'
      2. Explicit authorized scope match (`IN_SCOPE`) -> returns status='authorized'
      3. Unlisted subdomain of a root domain managed by an existing engagement
         -> returns status='unlisted_subdomain' (NEVER auto-authorized)
      4. Otherwise -> returns status='unmatched'
    """
    host, _ = _normalize_host(target)
    if not host:
        return {"status": "unmatched", "program": None, "decision": None}

    target_root = _extract_root_domain(host)
    engagements = [p for p in list_persistent_engagements() if getattr(p, "authorization_confirmed", True)]

    # 1. Explicit exclusions take absolute precedence across all active engagements
    for prog in engagements:
        chk = prog.validate_asset(target)
        if chk.get("decision") == "OUT_OF_SCOPE_EXCLUDED":
            return {"status": "excluded", "program": prog, "decision": chk}

    # 2. Explicit allowlist match
    for prog in engagements:
        chk = prog.validate_asset(target)
        if chk.get("in_scope"):
            return {"status": "authorized", "program": prog, "decision": chk}

    # 3. Unlisted subdomain of a root domain governed by an explicit engagement allowlist
    for prog in engagements:
        managed_roots = set()
        for rule in list(prog.authorized_domains) + list(prog.authorized_applications):
            rh, _ = _normalize_host(rule)
            if rh and not rh.startswith("*."):
                managed_roots.add(_extract_root_domain(rh))
        if target_root and target_root in managed_roots:
            chk = prog.validate_asset(target)
            return {"status": "unlisted_subdomain", "program": prog, "decision": chk}

    return {"status": "unmatched", "program": None, "decision": None}


def list_programs() -> list[ProgramProfile]:
    out: list[ProgramProfile] = []
    seen: set[str] = set()
    if PROGRAMS_DIR.is_dir():
        for f in sorted(PROGRAMS_DIR.glob("*.json")):
            try:
                p = ProgramProfile.load(str(f))
                out.append(p)
                seen.add(p.slug)
            except Exception:
                continue
    legacy_root = STRIX_DIR / "bounty-programs"
    if legacy_root.is_dir():
        for sub in sorted(legacy_root.iterdir()):
            if sub.is_dir() and (sub / "scope_manifest.json").is_file() and slugify(sub.name) not in seen:
                try:
                    p = ProgramProfile.load(sub.name)
                    out.append(p)
                    seen.add(p.slug)
                except Exception:
                    continue
    return out


def parse_program_brief_text(text: str, program_name: str, official_url: str, platform: str = "direct") -> ProgramProfile:
    """Parse a plain-text or Markdown bug bounty program brief into a structured ProgramProfile."""
    auth_domains: list[str] = []
    auth_apps: list[str] = []
    excluded: list[str] = []
    accepted: list[str] = []
    oos_cats: list[str] = []
    restrictions: list[str] = []

    section = "general"
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue
        low = line.lower()
        if re.match(r"^#{1,4}\s+", line) or low.endswith(":"):
            if any(k in low for k in ("in scope", "in-scope", "authorized domain", "eligible asset")):
                section = "in_scope"
            elif any(k in low for k in ("out of scope", "out-of-scope", "excluded asset")):
                if "vulnerabilit" in low or "categor" in low:
                    section = "oos_cat"
                else:
                    section = "excluded"
            elif any(k in low for k in ("accepted vulnerab", "eligible vulnerab", "focus area")):
                section = "accepted_cat"
            elif any(k in low for k in ("restriction", "rule", "prohibited", "do not")):
                section = "restrictions"
            continue

        item = re.sub(r"^[-*•\d.)\s]+", "", line).strip().strip("`")
        if not item:
            continue
        if section == "in_scope":
            if item.startswith(("http://", "https://")):
                auth_apps.append(item)
                h, _ = _normalize_host(item)
                if h and h not in auth_domains:
                    auth_domains.append(h)
            else:
                auth_domains.append(item)
        elif section == "excluded":
            excluded.append(item)
        elif section == "accepted_cat":
            accepted.append(item)
        elif section == "oos_cat":
            oos_cats.append(item)
        elif section == "restrictions":
            restrictions.append(item)

    return ProgramProfile(
        program_name=program_name,
        slug=slugify(program_name),
        official_url=official_url,
        platform=platform,
        authorized_domains=sorted(set(auth_domains)),
        authorized_applications=sorted(set(auth_apps)),
        excluded_assets=sorted(set(excluded)),
        accepted_categories=accepted,
        out_of_scope_categories=oos_cats,
        testing_restrictions=restrictions or [
            "Non-destructive validation only",
            "No denial-of-service, brute-force account lockout, or social engineering",
            "Never access or exfiltrate real user PII; use isolated test accounts only",
        ],
    )


# ---------- Official Bugcrowd VRT Loader & Lookup ----------

def load_bugcrowd_vrt_entries() -> list[dict[str, Any]]:
    """Flatten official Bugcrowd VRT JSON + CWE mappings into searchable entries."""
    if not VRT_JSON.is_file():
        return []
    vrt_data = json.loads(VRT_JSON.read_text(encoding="utf-8"))
    cwe_map: dict[str, list[str]] = {}

    if VRT_CWE_JSON.is_file():
        cwe_raw = json.loads(VRT_CWE_JSON.read_text(encoding="utf-8"))
        def _walk_cwe(nodes: list[dict], prefix: str = "") -> None:
            for n in nodes:
                nid = n.get("id", "")
                key = f"{prefix}.{nid}" if prefix else nid
                if n.get("cwe"):
                    cwe_map[key] = list(n["cwe"])
                if n.get("children"):
                    _walk_cwe(n["children"], key)
        _walk_cwe(cwe_raw.get("content", []))

    flat: list[dict[str, Any]] = []
    version = vrt_data.get("metadata", {}).get("version", "unknown")

    def _walk(nodes: list[dict], path_ids: list[str], path_names: list[str]) -> None:
        for n in nodes:
            nid = n.get("id", "")
            nname = n.get("name", nid)
            cur_ids = path_ids + [nid]
            cur_names = path_names + [nname]
            key = ".".join(cur_ids)
            prio = n.get("priority")
            # Inherit closest CWE mapping
            cwes: list[str] = []
            for klen in range(len(cur_ids), 0, -1):
                cand = ".".join(cur_ids[:klen])
                if cand in cwe_map:
                    cwes = cwe_map[cand]
                    break
            if prio is not None or not n.get("children"):
                flat.append({
                    "vrt_id": key,
                    "name": " > ".join(cur_names),
                    "category": cur_names[0] if cur_names else "",
                    "priority": f"P{prio}" if isinstance(prio, int) else "Varies",
                    "priority_num": prio if isinstance(prio, int) else 5,
                    "cwe": cwes,
                    "vrt_version": version,
                })
            if n.get("children"):
                _walk(n["children"], cur_ids, cur_names)

    _walk(vrt_data.get("content", []), [], [])
    return flat


def lookup_vrt(query: str, limit: int = 10) -> list[dict[str, Any]]:
    """Search official Bugcrowd VRT entries by keyword or CWE ID."""
    entries = load_bugcrowd_vrt_entries()
    tokens = [t for t in re.findall(r"[a-z0-9_-]+", (query or "").lower()) if len(t) >= 2]
    if not tokens:
        return entries[:limit]
    scored: list[tuple[int, int, dict[str, Any]]] = []
    for e in entries:
        blob = f"{e['vrt_id']} {e['name']} {' '.join(e['cwe'])}".lower()
        hits = sum(1 for t in tokens if t in blob)
        if hits > 0:
            scored.append((-hits, e["priority_num"], e))
    scored.sort(key=lambda x: (x[0], x[1], x[2]["vrt_id"]))
    return [x[2] for x in scored[:limit]]


def ensure_example_program() -> Path:
    """Create a validated reference program template if none exist yet."""
    sample = PROGRAMS_DIR / "owasp-juice-shop-demo.json"
    if not sample.is_file():
        prof = ProgramProfile(
            program_name="OWASP Juice Shop Authorized Training Lab",
            slug="owasp-juice-shop-demo",
            official_url="https://owasp.org/www-project-juice-shop/",
            platform="direct",
            authorized_domains=["demo.owasp-juice.shop"],
            authorized_applications=["https://demo.owasp-juice.shop"],
            excluded_assets=["*.owasp.org", "github.com"],
            accepted_categories=[
                "SQL Injection",
                "Broken Object Level Authorization (IDOR/BOLA)",
                "Broken Function Level Authorization (BFLA)",
                "Cross-Site Scripting (XSS)",
                "Authentication & JWT Weaknesses",
                "Business Logic & Price Manipulation",
                "Server-Side Request Forgery (SSRF)",
                "Sensitive Data Exposure",
            ],
            out_of_scope_categories=[
                "Denial of Service (DoS/DDoS)",
                "Social Engineering / Phishing",
                "Missing Best-Practice Headers Without Demonstrated Impact",
                "Self-XSS Without Chaining",
            ],
            testing_restrictions=[
                "Non-destructive proof-of-concept validation only",
                "No automated DoS or destructive database modifications",
                "Never reuse discovered credentials on external services",
            ],
            rate_limits={"max_requests_per_second": 5, "max_concurrency": 2, "custom_header": ""},
            automation_policy="limited_rate_controlled",
            reward_information={
                "published": False,
                "currency": "USD",
                "P1_Critical": "Training Lab (N/A)",
                "P2_High": "Training Lab (N/A)",
                "P3_Medium": "Training Lab (N/A)",
                "P4_Low": "Training Lab (N/A)",
            },
            notes="Reference authorized training program profile demonstrating all 12 STRIX governance fields.",
        )
        return prof.save()
    return sample
