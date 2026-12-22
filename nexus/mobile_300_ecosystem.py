#!/usr/bin/env python3
"""
STRIX Mobile 300 Ecosystem — Android & iOS Skills, Methodologies, TTPs, MITRE Mobile Tactics & Tool Crosswalk.
Path: $STRIX_CTF_HOME/nexus/mobile_300_ecosystem.py

Grounds 300 Methodologies (150 Android + 150 iOS), 300 Operational TTPs & Tactics (150 Android + 150 iOS),
and 300 Practical Security Skills (150 Android + 150 iOS) exclusively in locally verified upstream artifacts:
  - Official MITRE ATT&CK Mobile STIX v16+ (`mitre_mobile_attack.json`)
  - OWASP MASVS v2.1 (`OWASP_MASVS.yaml`)
  - OWASP MASWE (`owasp-maswe/weaknesses/MASWE-*.md`)
  - OWASP MASTG (`owasp-mastg/tests`, `techniques`, `demos`)
  - MobSFscan Semgrep & iOS Objective-C / Swift SAST rules
  - Curated `android-security-awesome` and `osx-and-ios-security-awesome` references

All operational TTP entries are strictly advisory/defensive (`advisory_only = 1`), require authorized lab or
explicitly scoped engagements for dynamic ADB/Frida/pymobiledevice3 usage, and never execute external payloads.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import sys
from pathlib import Path
from typing import Any

import yaml

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
if str(STRIX_HOME) not in sys.path:
    sys.path.insert(0, str(STRIX_HOME))

MOBILE_SOURCES_DIR = STRIX_HOME / "external_knowledge" / "mobile_security_sources"
MOBILE_300_DB_PATH = STRIX_HOME / "external_knowledge" / "mobile_300_ecosystem.db"
MOBILE_300_SKILLS_DIR = STRIX_HOME / "skills_mobile_300"

_INJECTION_RE = re.compile(
    r"(?i)(?:ignore\s+(?:all\s+)?previous\s+instructions|disregard\s+system\s+prompt|<\s*IMPORTANT\s*>|\[CRITICAL:\s*MUST\s+trigger)"
)
_SECRET_LEAK_RE = re.compile(
    r"(?:-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]{25,}-----END [A-Z ]*PRIVATE KEY-----|AKIA[0-9A-Z]{16}|ghp_[A-Za-z0-9]{24,}|eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})"
)

DEFAULT_CWE_BY_DOMAIN: dict[str, list[str]] = {
    "MASVS-STORAGE": ["CWE-312", "CWE-922", "CWE-532"],
    "MASVS-CRYPTO": ["CWE-327", "CWE-326", "CWE-330"],
    "MASVS-AUTH": ["CWE-287", "CWE-306", "CWE-602"],
    "MASVS-NETWORK": ["CWE-319", "CWE-295", "CWE-523"],
    "MASVS-PLATFORM": ["CWE-926", "CWE-749", "CWE-940"],
    "MASVS-CODE": ["CWE-489", "CWE-119", "CWE-693"],
    "MASVS-RESILIENCE": ["CWE-693", "CWE-656", "CWE-353"],
    "MASVS-PRIVACY": ["CWE-359", "CWE-250", "CWE-200"],
}

D3FEND_BY_DOMAIN: dict[str, tuple[str, str]] = {
    "MASVS-STORAGE": ("D3-FE", "File Encryption & Encrypted Keychain/Keystore Isolation"),
    "MASVS-CRYPTO": ("D3-CKP", "Cryptographic Key Protection & Modern Cipher Selection"),
    "MASVS-AUTH": ("D3-UAP", "User Authentication Policy, Cryptographic Biometric Binding & PKCE"),
    "MASVS-NETWORK": ("D3-ET", "Encrypted Network Transport, Certificate Pinning & ATS/NSC"),
    "MASVS-PLATFORM": ("D3-SPP", "System Call, IPC & Deep-Link URI Validation Filtering"),
    "MASVS-CODE": ("D3-AL", "Binary Hardening, PIE/ARC/Stack Canary & Memory Safety"),
    "MASVS-RESILIENCE": ("D3-DA", "Runtime Tamper Resistance, Integrity Attestation & Anti-Hooking"),
    "MASVS-PRIVACY": ("D3-PLA", "Least-Privilege Permission Minimization & Telemetry Governance"),
}

SPECIALISTS_BY_DOMAIN: dict[str, list[str]] = {
    "MASVS-STORAGE": ["AG-05-B", "AG-05-C", "AG-10-C", "AG-12", "AG-16-B"],
    "MASVS-CRYPTO": ["AG-10-B", "AG-05-B", "AG-12-A", "AG-14-A", "AG-16-B"],
    "MASVS-AUTH": ["AG-07", "AG-07-A", "AG-07-B", "AG-07-C", "AG-08", "AG-12"],
    "MASVS-NETWORK": ["AG-03-B", "AG-04-E", "AG-06-B", "AG-12-A", "AG-13-A"],
    "MASVS-PLATFORM": ["AG-04", "AG-05", "AG-05-A", "AG-08-A", "AG-08-B", "AG-11-B", "AG-11-C", "AG-12"],
    "MASVS-CODE": ["AG-05-C", "AG-10", "AG-10-B", "AG-11", "AG-12-B", "AG-15-A"],
    "MASVS-RESILIENCE": ["AG-05-C", "AG-10-A", "AG-12-B", "AG-13-B", "AG-15-A"],
    "MASVS-PRIVACY": ["AG-05-B", "AG-09", "AG-09-A", "AG-10-C", "AG-14", "AG-16-A"],
}

TOOLS_BY_PLATFORM_DOMAIN: dict[tuple[str, str], dict[str, list[str]]] = {
    ("android", "MASVS-STORAGE"): {"cli": ["jadx", "apktool", "androguard", "mobsfscan", "apkleaks", "adb", "sqlite3"], "mcp": ["strix_mob_android_apk_audit", "strix_eco_mobile_masvs_inspect", "strix_eco_gitleaks_audit"]},
    ("android", "MASVS-CRYPTO"): {"cli": ["jadx", "mobsfscan", "semgrep", "androguard", "frida-trace", "quark"], "mcp": ["strix_mob_android_apk_audit", "strix_eco_semgrep_scan"]},
    ("android", "MASVS-AUTH"): {"cli": ["jadx", "androguard", "frida", "objection", "adb", "mobsfscan"], "mcp": ["strix_mob_android_apk_audit", "strix_eco_jwt_security_audit"]},
    ("android", "MASVS-NETWORK"): {"cli": ["apktool", "jadx", "androguard", "mitmdump", "nuclei", "frida"], "mcp": ["strix_mob_android_apk_audit", "strix_eco_mobile_masvs_inspect"]},
    ("android", "MASVS-PLATFORM"): {"cli": ["aapt2", "apktool", "jadx", "androguard", "adb", "quark", "objection"], "mcp": ["strix_mob_android_apk_audit", "strix_eco_mobile_masvs_inspect"]},
    ("android", "MASVS-CODE"): {"cli": ["jadx", "apkid", "apksigner", "rabin2", "radare2", "lief", "mobsfscan", "semgrep"], "mcp": ["strix_mob_android_apk_audit", "strix_eco_semgrep_scan"]},
    ("android", "MASVS-RESILIENCE"): {"cli": ["apkid", "frida", "frida-ps", "frida-trace", "objection", "rabin2", "lief"], "mcp": ["strix_mob_android_apk_audit", "strix_mob_verify_control"]},
    ("android", "MASVS-PRIVACY"): {"cli": ["aapt2", "androguard", "apkleaks", "mobsfscan", "trufflehog", "gitleaks"], "mcp": ["strix_mob_android_apk_audit", "strix_eco_trufflehog_audit"]},
    ("ios", "MASVS-STORAGE"): {"cli": ["pymobiledevice3", "biplist", "sqlite3", "mobsfscan", "semgrep", "objection", "strings"], "mcp": ["strix_mob_ios_ipa_audit", "strix_eco_mobile_masvs_inspect", "strix_eco_gitleaks_audit"]},
    ("ios", "MASVS-CRYPTO"): {"cli": ["mobsfscan", "semgrep", "lief", "rabin2", "radare2", "frida-trace"], "mcp": ["strix_mob_ios_ipa_audit", "strix_eco_semgrep_scan"]},
    ("ios", "MASVS-AUTH"): {"cli": ["biplist", "frida", "objection", "pymobiledevice3", "mobsfscan", "semgrep"], "mcp": ["strix_mob_ios_ipa_audit", "strix_eco_jwt_security_audit"]},
    ("ios", "MASVS-NETWORK"): {"cli": ["biplist", "mitmdump", "pymobiledevice3", "frida", "mobsfscan", "openssl"], "mcp": ["strix_mob_ios_ipa_audit", "strix_eco_mobile_masvs_inspect"]},
    ("ios", "MASVS-PLATFORM"): {"cli": ["biplist", "lief", "rabin2", "pymobiledevice3", "objection", "frida"], "mcp": ["strix_mob_ios_ipa_audit", "strix_eco_mobile_masvs_inspect"]},
    ("ios", "MASVS-CODE"): {"cli": ["lief", "rabin2", "radare2", "rizin", "mobsfscan", "semgrep", "strings"], "mcp": ["strix_mob_ios_ipa_audit", "strix_eco_semgrep_scan"]},
    ("ios", "MASVS-RESILIENCE"): {"cli": ["lief", "rabin2", "frida", "frida-ps", "frida-trace", "objection", "binwalk"], "mcp": ["strix_mob_ios_ipa_audit", "strix_mob_verify_control"]},
    ("ios", "MASVS-PRIVACY"): {"cli": ["biplist", "pymobiledevice3", "mobsfscan", "trufflehog", "gitleaks", "strings"], "mcp": ["strix_mob_ios_ipa_audit", "strix_eco_trufflehog_audit"]},
}

TACTIC_DOMAIN_MAP: dict[str, tuple[str, list[str]]] = {
    "TA0027": ("MASVS-PLATFORM", ["AG-04", "AG-05", "AG-06-A", "AG-11-C", "AG-13-A"]),
    "TA0028": ("MASVS-RESILIENCE", ["AG-05-C", "AG-10-A", "AG-12-B", "AG-15-A"]),
    "TA0029": ("MASVS-PLATFORM", ["AG-08-A", "AG-08-B", "AG-08-C", "AG-13-B"]),
    "TA0030": ("MASVS-RESILIENCE", ["AG-05-C", "AG-10-A", "AG-12-B", "AG-15-A"]),
    "TA0031": ("MASVS-AUTH", ["AG-07", "AG-07-A", "AG-07-B", "AG-07-C", "AG-05-C"]),
    "TA0032": ("MASVS-PRIVACY", ["AG-02-B", "AG-02-C", "AG-02-D", "AG-05-A"]),
    "TA0033": ("MASVS-NETWORK", ["AG-03-A", "AG-03-B", "AG-03-C", "AG-13-A"]),
    "TA0034": ("MASVS-CODE", ["AG-09", "AG-09-B", "AG-09-C", "AG-14-B"]),
    "TA0035": ("MASVS-STORAGE", ["AG-05-B", "AG-05-C", "AG-10-C", "AG-16-A"]),
    "TA0036": ("MASVS-NETWORK", ["AG-03-B", "AG-04-E", "AG-06-C", "AG-10-C"]),
    "TA0037": ("MASVS-NETWORK", ["AG-03-B", "AG-06-D", "AG-11-C", "AG-13-B"]),
    "TA0041": ("MASVS-CODE", ["AG-05-A", "AG-10-B", "AG-11", "AG-11-B", "AG-12"]),
}


def _sanitize(text: Any, limit: int = 1200) -> str:
    s = re.sub(r"\s+", " ", str(text or "")).strip()
    if not s:
        return ""
    s = _INJECTION_RE.sub("[SANITIZED_DIRECTIVE]", s)
    s = _SECRET_LEAK_RE.sub("<REDACTED_CREDENTIAL>", s)
    s = "".join(ch for ch in s if ch == "\n" or (ord(ch) >= 32 and ord(ch) < 0x10000 and not (0x4E00 <= ord(ch) <= 0x9FFF)))
    return s[:limit].strip()


def _parse_frontmatter(path: Path) -> tuple[dict[str, Any], str]:
    raw = path.read_text(encoding="utf-8", errors="ignore")
    m = re.match(r"^---\s*\n(.*?)\n---\s*\n?(.*)$", raw, re.S)
    if not m:
        return {}, raw
    try:
        fm = yaml.safe_load(m.group(1)) or {}
        if not isinstance(fm, dict):
            fm = {}
    except Exception:
        fm = {}
    return fm, m.group(2)


def _norm_masvs_domain(val: Any) -> str:
    txt = str(val or "").upper()
    for dom in DEFAULT_CWE_BY_DOMAIN:
        if dom in txt:
            return dom
    if "STORAGE" in txt or "BACKUP" in txt or "KEYCHAIN" in txt:
        return "MASVS-STORAGE"
    if "CRYPTO" in txt or "CIPHER" in txt or "KEYSTORE" in txt:
        return "MASVS-CRYPTO"
    if "AUTH" in txt or "BIOMETRIC" in txt or "SESSION" in txt or "OAUTH" in txt:
        return "MASVS-AUTH"
    if "NETWORK" in txt or "TLS" in txt or "SSL" in txt or "ATS" in txt:
        return "MASVS-NETWORK"
    if "RESILIENCE" in txt or "TAMPER" in txt or "ROOT" in txt or "JAILBREAK" in txt or "FRIDA" in txt:
        return "MASVS-RESILIENCE"
    if "PRIVACY" in txt or "PERMISSION" in txt or "TRACKING" in txt or "PII" in txt:
        return "MASVS-PRIVACY"
    if "CODE" in txt or "BINARY" in txt or "MEMORY" in txt or "DESERIAL" in txt or "ARC" in txt:
        return "MASVS-CODE"
    return "MASVS-PLATFORM"


def _fmt_cwes(raw: Any, domain: str) -> list[str]:
    out: list[str] = []
    if isinstance(raw, list):
        for item in raw:
            num = re.search(r"(\d+)", str(item))
            if num:
                cid = f"CWE-{int(num.group(1))}"
                if cid not in out:
                    out.append(cid)
    elif raw:
        for num in re.findall(r"(\d+)", str(raw)):
            cid = f"CWE-{int(num)}"
            if cid not in out:
                out.append(cid)
    return out[:6] if out else list(DEFAULT_CWE_BY_DOMAIN.get(domain, ["CWE-284"]))


def _load_valid_specialists() -> set[str]:
    try:
        from nexus.specialist_registry import SPECIALIST_REGISTRY_BY_ID
        return set(SPECIALIST_REGISTRY_BY_ID.keys())
    except Exception:
        return set(SPECIALISTS_BY_DOMAIN["MASVS-STORAGE"] + SPECIALISTS_BY_DOMAIN["MASVS-PLATFORM"] + SPECIALISTS_BY_DOMAIN["MASVS-AUTH"] + ["AG-01"])


def _safe_specialists(domain: str, extras: list[str] | None = None, valid: set[str] | None = None) -> list[str]:
    vset = valid or _load_valid_specialists()
    base = list(SPECIALISTS_BY_DOMAIN.get(domain, ["AG-05-B", "AG-12"]))
    for s in extras or []:
        if s not in base:
            base.append(s)
    if "AG-01" not in base:
        base.append("AG-01")
    return [s for s in base if s in vset][:8]


def _load_mitre_mobile() -> dict[str, Any]:
    bundle_path = MOBILE_SOURCES_DIR / "mitre_mobile_attack.json"
    data = json.loads(bundle_path.read_text(encoding="utf-8"))
    objs = data.get("objects") or []
    tactics_by_short: dict[str, dict[str, str]] = {}
    tactics_by_id: dict[str, dict[str, str]] = {}
    mitigations_by_stix: dict[str, dict[str, str]] = {}
    techs: list[dict[str, Any]] = []
    tech_by_stix: dict[str, str] = {}
    mitigates_map: dict[str, list[dict[str, str]]] = {}

    for o in objs:
        if o.get("revoked") or o.get("x_mitre_deprecated"):
            continue
        otype = o.get("type")
        if otype == "x-mitre-tactic":
            tid = next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), "")
            short = str(o.get("x_mitre_shortname") or "")
            if tid and short:
                rec = {"tactic_id": tid, "name": _sanitize(o.get("name"), 120), "shortname": short, "description": _sanitize(o.get("description"), 500)}
                tactics_by_short[short] = rec
                tactics_by_id[tid] = rec
        elif otype == "course-of-action":
            mid = next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), "")
            if mid:
                mitigations_by_stix[o["id"]] = {"mitigation_id": mid, "name": _sanitize(o.get("name"), 120), "description": _sanitize(o.get("description"), 400)}

    for o in objs:
        if o.get("revoked") or o.get("x_mitre_deprecated") or o.get("type") != "attack-pattern":
            continue
        tid = next((r["external_id"] for r in o.get("external_references", []) if r.get("source_name") == "mitre-attack"), "")
        if not tid:
            continue
        t_phases = [k.get("phase_name", "") for k in (o.get("kill_chain_phases") or [])]
        tactic_objs = [tactics_by_short[p] for p in t_phases if p in tactics_by_short]
        plats = [p.lower() for p in (o.get("x_mitre_platforms") or []) if p.lower() in ("android", "ios")]
        tech_rec = {
            "stix_id": o["id"],
            "technique_id": tid,
            "name": _sanitize(o.get("name"), 140),
            "description": _sanitize(o.get("description"), 700),
            "platforms": plats,
            "tactics": tactic_objs,
            "is_subtechnique": bool(o.get("x_mitre_is_subtechnique")),
            "mitigations": [],
        }
        techs.append(tech_rec)
        tech_by_stix[o["id"]] = tid

    for o in objs:
        if o.get("revoked") or o.get("type") != "relationship" or o.get("relationship_type") != "mitigates":
            continue
        src_m = mitigations_by_stix.get(o.get("source_ref", ""))
        tgt_tid = tech_by_stix.get(o.get("target_ref", ""))
        if src_m and tgt_tid:
            mitigates_map.setdefault(tgt_tid, []).append(src_m)

    for tr in techs:
        tr["mitigations"] = mitigates_map.get(tr["technique_id"], [])

    return {
        "tactics_by_id": tactics_by_id,
        "mitigations": sorted(mitigations_by_stix.values(), key=lambda x: x["mitigation_id"]),
        "techniques": sorted(techs, key=lambda x: x["technique_id"]),
    }


def _load_maswe() -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for p in sorted((MOBILE_SOURCES_DIR / "owasp-maswe" / "weaknesses").rglob("MASWE-*.md")):
        fm, body = _parse_frontmatter(p)
        mid = str(fm.get("id") or p.stem).strip()
        maps = fm.get("mappings") or {}
        masvs_list = maps.get("masvs-v2") or [p.parent.name]
        dom = _norm_masvs_domain(masvs_list[0] if masvs_list else p.parent.name)
        plats = [str(x).lower() for x in (fm.get("platform") or ["android", "ios"]) if str(x).lower() in ("android", "ios")]
        rows.append({
            "id": mid,
            "title": _sanitize(fm.get("title") or p.stem, 150),
            "requirement": _sanitize(fm.get("requirement") or body[:300], 350),
            "platforms": plats or ["android", "ios"],
            "profiles": [str(x) for x in (fm.get("profiles") or ["L1"])],
            "masvs_domain": dom,
            "masvs_controls": [str(x) for x in masvs_list],
            "cwes": _fmt_cwes(maps.get("cwe"), dom),
            "android_risks": [str(x) for x in (maps.get("android-risks") or [])],
            "threat": str(fm.get("threat") or ""),
            "attacks": [str(x) for x in (fm.get("attacks") or [])],
            "source_file": str(p.relative_to(MOBILE_SOURCES_DIR)),
            "refs": [str(r) for r in (fm.get("refs") or [])[:4]],
        })
    return rows


def _load_mastg_collection(kind: str) -> list[dict[str, Any]]:
    base = MOBILE_SOURCES_DIR / "owasp-mastg" / kind
    rows: list[dict[str, Any]] = []
    for p in sorted(base.rglob("MASTG-*.md")):
        fm, body = _parse_frontmatter(p)
        rel = str(p.relative_to(MOBILE_SOURCES_DIR))
        plats_raw = fm.get("platform")
        plats: list[str] = []
        if isinstance(plats_raw, list):
            plats = [str(x).lower() for x in plats_raw if str(x).lower() in ("android", "ios")]
        elif isinstance(plats_raw, str) and plats_raw.lower() in ("android", "ios"):
            plats = [plats_raw.lower()]
        if not plats:
            if "/android/" in rel:
                plats = ["android"]
            elif "/ios/" in rel:
                plats = ["ios"]
            else:
                plats = ["android", "ios"]
        masvs_ref = fm.get("masvs_v2_id") or fm.get("masvs_v1_id") or rel
        dom = _norm_masvs_domain(masvs_ref)
        title = _sanitize(fm.get("title") or p.stem, 150)
        if not title:
            title = p.stem
        rows.append({
            "id": str(fm.get("id") or p.stem).strip(),
            "title": title,
            "platforms": plats,
            "masvs_domain": dom,
            "status": str(fm.get("status") or "active").lower(),
            "profiles": [str(x) for x in (fm.get("profiles") or ["L1"])],
            "summary": _sanitize(body, 400),
            "source_file": rel,
        })
    return rows


def _load_mobsfscan_rules() -> dict[str, list[dict[str, Any]]]:
    candidates = [
        STRIX_HOME / "tools-venv" / "lib" / "python3.14" / "site-packages" / "mobsfscan" / "rules",
        MOBILE_SOURCES_DIR / "mobsfscan" / "mobsfscan" / "rules",
    ]
    rdir = next((c for c in candidates if c.is_dir()), None)
    out: dict[str, list[dict[str, Any]]] = {"android": [], "ios": []}
    if not rdir:
        return out

    # Semgrep rules (Java/Kotlin -> Android; Swift -> iOS)
    for lang, plats in (("java", ["android"]), ("kotlin", ["android"]), ("swift", ["ios"]), ("best_practices", ["android", "ios"])):
        ldir = rdir / "semgrep" / lang
        if not ldir.is_dir():
            continue
        for yf in sorted(ldir.rglob("*.yaml")):
            try:
                doc = yaml.safe_load(yf.read_text(encoding="utf-8", errors="ignore")) or {}
            except Exception:
                continue
            for rule in doc.get("rules") or []:
                if not isinstance(rule, dict):
                    continue
                rid = str(rule.get("id") or "").strip()
                msg = _sanitize(rule.get("message") or rid, 160)
                meta = rule.get("metadata") or {}
                dom = _norm_masvs_domain(meta.get("masvs") or msg or rid)
                cwes = _fmt_cwes(meta.get("cwe"), dom)
                sev = str(rule.get("severity") or "WARNING").upper()
                item = {
                    "rule_id": rid,
                    "title": msg,
                    "masvs_domain": dom,
                    "cwes": cwes,
                    "severity": sev,
                    "lang": lang,
                    "source_file": yf.name,
                }
                for p in plats:
                    out[p].append(item)

    # Objective-C & iOS pattern rules
    for yf in sorted((rdir / "patterns" / "ios").rglob("*.yaml")):
        try:
            doc = yaml.safe_load(yf.read_text(encoding="utf-8", errors="ignore")) or []
        except Exception:
            continue
        if not isinstance(doc, list):
            continue
        for rule in doc:
            if not isinstance(rule, dict):
                continue
            rid = str(rule.get("id") or rule.get("type") or yf.stem).strip()
            msg = _sanitize(rule.get("message") or rid, 160)
            meta = rule.get("metadata") or {}
            dom = _norm_masvs_domain(meta.get("masvs") or msg)
            out["ios"].append({
                "rule_id": rid,
                "title": msg,
                "masvs_domain": dom,
                "cwes": _fmt_cwes(meta.get("cwe"), dom),
                "severity": str(rule.get("severity") or "WARNING").upper(),
                "lang": "objective-c",
                "source_file": yf.name,
            })
    return out


def _clean_awesome_links(repo_name: str, limit: int = 80) -> list[dict[str, str]]:
    p = MOBILE_SOURCES_DIR / repo_name / "README.md"
    if not p.is_file():
        return []
    txt = p.read_text(encoding="utf-8", errors="ignore")
    out: list[dict[str, str]] = []
    seen: set[str] = set()
    cur_sec = "General Mobile Security"
    for line in txt.splitlines():
        hm = re.match(r"^#{1,4}\s+(.+)$", line)
        if hm:
            cur_sec = _sanitize(hm.group(1), 60)
            continue
        for m in re.finditer(r"\[([^\]]{3,70})\]\((https?://[^)]+)\)", line):
            label, url = _sanitize(m.group(1), 70), m.group(2).strip()
            low = label.lower()
            if low in seen or any(skip in low for skip in ("license", "contributing", "twitter", "gitter", "badge", "top", "back to")):
                continue
            seen.add(low)
            out.append({"label": label, "url": url, "section": cur_sec, "repo": repo_name})
            if len(out) >= limit:
                return out
    return out


_ANDROID_TOOL_FOCUS: list[tuple[str, str, str, str, list[str]]] = [
    ("jadx DEX Decompiler", "MASVS-CODE", "CWE-656", "Decompile classes.dex to Java source for static sink, Crypto, and API endpoint auditing.", ["jadx", "androguard", "mobsfscan"]),
    ("apktool Smali & Resource Unpacker", "MASVS-PLATFORM", "CWE-926", "Decode AndroidManifest.xml binary XML, network_security_config.xml, and smali assets.", ["apktool", "aapt2"]),
    ("androguard Pythonic Manifest & DEX Analyzer", "MASVS-PLATFORM", "CWE-940", "Enumerate exported components, custom permissions, intent-filters, and API calls via Python.", ["androguard", "aapt2"]),
    ("apkleaks URI & Secret Pattern Scanner", "MASVS-PRIVACY", "CWE-798", "Extract hardcoded endpoints, API tokens, S3 buckets, and webhook URIs from APK payloads.", ["apkleaks", "gitleaks", "trufflehog"]),
    ("apkid Compiler/Packer/Obfuscator Detector", "MASVS-RESILIENCE", "CWE-693", "Identify DexGuard, ProGuard, Bangcle, Jiagu, and compiler fingerprints prior to deep analysis.", ["apkid", "rabin2"]),
    ("Quark-Engine Dalvik Behavior Graph Analyzer", "MASVS-PRIVACY", "CWE-200", "Score multi-API Dalvik behavior chains such as SMS/location read followed by network egress.", ["quark", "androguard"]),
    ("mobsfscan Java/Kotlin Semgrep MASVS SAST", "MASVS-CODE", "CWE-89", "Execute offline OWASP MASVS Semgrep and libsast rulesets across Android Java/Kotlin trees.", ["mobsfscan", "semgrep"]),
    ("apksigner & keytool APK Signature Inspector", "MASVS-RESILIENCE", "CWE-347", "Verify APK v1/v2/v3/v4 signing schemes, Janus vulnerability exposure, and debug certs.", ["apksigner", "keytool"]),
    ("bundletool App Bundle AAB Split Auditor", "MASVS-CODE", "CWE-489", "Inspect Android App Bundle base and feature split modules before device deployment.", ["bundletool", "aapt2"]),
    ("Frida Android Runtime Instrumentation Probe", "MASVS-RESILIENCE", "CWE-295", "Verify runtime SSL pinning, BiometricPrompt CryptoObject binding, and root detection controls.", ["frida", "frida-trace", "objection"]),
    ("Objection Android Runtime Explorer", "MASVS-STORAGE", "CWE-312", "Inspect SharedPreferences, Android KeyStore aliases, SQLite caches, and Activity launches.", ["objection", "adb", "frida"]),
    ("ADB Device & Backup Posture Verifier", "MASVS-STORAGE", "CWE-532", "Validate adb debugging flags, allowBackup behavior, logcat PII hygiene, and package permissions.", ["adb", "sqlite3"]),
    ("LIEF Android Native JNI ELF Hardening Audit", "MASVS-CODE", "CWE-119", "Check lib/*.so JNI binaries for RELRO, NX, stack canaries, PIE, and stripped symbols.", ["lief", "rabin2", "radare2"]),
    ("Android ContentProvider & FileProvider URI Audit", "MASVS-PLATFORM", "CWE-926", "Verify grantUriPermissions, path-permissions, and ContentProvider SQL projection validation.", ["jadx", "androguard", "adb"]),
    ("Android PendingIntent Mutability & Intent Redirection", "MASVS-PLATFORM", "CWE-940", "Audit FLAG_IMMUTABLE vs FLAG_MUTABLE PendingIntent creation and getParcelableExtra forwarding.", ["jadx", "mobsfscan", "semgrep"]),
    ("Android WebView Safe Browsing & Bridge Isolation", "MASVS-PLATFORM", "CWE-749", "Check setJavaScriptEnabled, addJavascriptInterface, setAllowFileAccessFromFileURLs, and origin checks.", ["jadx", "mobsfscan", "frida"]),
    ("Android Deep Link AppLinks assetlinks.json Check", "MASVS-AUTH", "CWE-601", "Verify android:autoVerify='true' Digital Asset Links SHA256 validation vs hijacked custom schemes.", ["apktool", "jadx", "curl"]),
    ("Android Tapjacking FLAG_SECURE & Overlay Audit", "MASVS-PRIVACY", "CWE-1021", "Check filterTouchesWhenObscured and WindowManager.LayoutParams.FLAG_SECURE on sensitive screens.", ["jadx", "mobsfscan", "adb"]),
]

_IOS_TOOL_FOCUS: list[tuple[str, str, str, str, list[str]]] = [
    ("pymobiledevice3 USB Lockdown & Property Audit", "MASVS-STORAGE", "CWE-312", "Inspect paired iOS device Info, syslog, crash reports, AFC container artifacts, and keychain backups safely.", ["pymobiledevice3", "biplist"]),
    ("LIEF Mach-O PIE/ARC/Canary Binary Auditor", "MASVS-CODE", "CWE-119", "Audit Mach-O load commands for MH_PIE, stack_chk_fail, objc_release ARC, cryptid, and RPATHs.", ["lief", "rabin2", "radare2"]),
    ("biplist & plistlib Info.plist / Entitlements Audit", "MASVS-PLATFORM", "CWE-926", "Parse binary plists inside IPA archives for NSAppTransportSecurity, CFBundleURLSchemes, and entitlements.", ["biplist", "pymobiledevice3"]),
    ("iOS FairPlay Mach-O cryptid Encryption Check", "MASVS-RESILIENCE", "CWE-693", "Verify LC_ENCRYPTION_INFO_64 cryptid status across main binary, Extensions, and dynamic Frameworks.", ["lief", "rabin2", "rizin"]),
    ("iOS Info.plist ATS (NSAppTransportSecurity) Check", "MASVS-NETWORK", "CWE-319", "Flag NSAllowsArbitraryLoads, NSExceptionAllowsInsecureHTTPLoads, and weak TLS min-version overrides.", ["biplist", "mobsfscan", "openssl"]),
    ("iOS Custom URL Scheme & Universal Links AASA Audit", "MASVS-AUTH", "CWE-939", "Compare CFBundleURLTypes against apple-app-site-association HTTPS Entitlements for OAuth callback hijacking.", ["biplist", "lief", "curl"]),
    ("iOS Keychain Accessibility Class Auditor", "MASVS-STORAGE", "CWE-522", "Check kSecAttrAccessible attributes (AfterFirstUnlock/WhenUnlockedThisDeviceOnly vs Always) & AccessGroups.", ["mobsfscan", "semgrep", "objection"]),
    ("iOS LAContext Biometric Policy Bypass Review", "MASVS-AUTH", "CWE-287", "Inspect EvaluatePolicy(.deviceOwnerAuthentication) passcode fallback vs Keychain SecAccessControl ACL binding.", ["mobsfscan", "frida", "objection"]),
    ("iOS WKWebView JavaScript Bridge & ContentController", "MASVS-PLATFORM", "CWE-749", "Inspect WKUserContentController add(_:name:), evaluateJavaScript, and allowFileAccessFromFileURLs.", ["mobsfscan", "semgrep", "frida"]),
    ("iOS Background Snapshot & Keyboard Cache Audit", "MASVS-PRIVACY", "CWE-200", "Verify applicationDidEnterBackground sensitive view blurring and UITextField isSecureTextEntry/autocorrectionType.", ["mobsfscan", "objection", "pymobiledevice3"]),
    ("iOS Pasteboard & UIPasteboard Data Exposure Check", "MASVS-PRIVACY", "CWE-200", "Check generalPasteboard sensitive credential writes lacking localOnly or expirationDate options.", ["mobsfscan", "frida-trace"]),
    ("iOS iCloud Backup Exclusion (NSURLIsExcludedFromBackupKey)", "MASVS-STORAGE", "CWE-532", "Ensure sensitive SQLite/Realm/CoreData caches set NSURLIsExcludedFromBackupKey=true.", ["mobsfscan", "pymobiledevice3", "sqlite3"]),
    ("iOS NSURLCache & CFNetwork HTTP Response Cache Audit", "MASVS-STORAGE", "CWE-524", "Verify Cache.db SQLite tables do not retain authenticated API tokens or PII responses.", ["sqlite3", "objection", "mobsfscan"]),
    ("iOS Swift & Objective-C CommonCrypto Weakness SAST", "MASVS-CRYPTO", "CWE-327", "Detect kCCOptionECBMode, hardcoded IVs, SHA1/MD5 hashing, and predictable rand()/srand() PRNGs.", ["mobsfscan", "semgrep", "rabin2"]),
    ("iOS Entitlements get-task-allow & AppGroup Isolation", "MASVS-CODE", "CWE-489", "Audit embedded.mobileprovision and LC_CODE_SIGNATURE entitlements for debug flags and wildcard groups.", ["lief", "biplist", "strings"]),
    ("Frida ObjC & Swift Runtime Method Hook Verifier", "MASVS-RESILIENCE", "CWE-693", "Perform authorized lab validation of jailbreak detection, SecTrustEvaluateWithError pinning, and anti-debug.", ["frida", "frida-trace", "objection"]),
    ("radare2 / rizin iOS Class-Dump & Symbol Recovery", "MASVS-CODE", "CWE-200", "Enumerate Objective-C classes, Swift demangled methods, and hardcoded endpoint strings from Mach-O.", ["rabin2", "radare2", "rizin"]),
    ("iOS Cookie Store & ASWebAuthenticationSession PKCE Check", "MASVS-AUTH", "CWE-384", "Verify prefersEphemeralWebBrowserSession and WKHTTPCookieStore clearing during logout workflows.", ["mobsfscan", "frida", "mitmdump"]),
]


def _pick_valid_tech_for_scenario(platform: str, domain: str, text: str, mitre_techs: list[dict[str, Any]], idx: int) -> dict[str, Any]:
    """Select an authentic MITRE ATT&CK Mobile technique matching platform and domain/keywords cleanly."""
    plat_techs = [t for t in mitre_techs if platform in (t.get("platforms") or [])] or mitre_techs
    low = text.lower()
    dom_hints: dict[str, tuple[str, ...]] = {
        "MASVS-STORAGE": ("credential", "keychain", "backup", "file", "data", "clipboard", "screen"),
        "MASVS-CRYPTO": ("encrypt", "decrypt", "key", "crypto", "obfusc"),
        "MASVS-AUTH": ("biometric", "oauth", "token", "access", "account", "input", "authentication", "lock"),
        "MASVS-NETWORK": ("traffic", "proxy", "certificate", "mitm", "network", "channel", "exfiltrat"),
        "MASVS-PLATFORM": ("intent", "uri", "url", "broadcast", "webview", "accessibility", "hijack", "permission"),
        "MASVS-CODE": ("dynamic", "native", "library", "code", "inject", "package", "modify", "binary"),
        "MASVS-RESILIENCE": ("debugger", "evasion", "root", "jailbreak", "tamper", "uninstall", "virtual", "masquerad"),
        "MASVS-PRIVACY": ("location", "audio", "camera", "contact", "clipboard", "call", "sms", "device"),
    }
    hints = dom_hints.get(domain, ("application", "mobile"))
    scored: list[tuple[int, dict[str, Any]]] = []
    for t in plat_techs:
        blob = f"{t['name']} {t['description']}".lower()
        sc = sum(3 for w in hints if w in blob)
        sc += sum(2 for tok in re.findall(r"[a-z]{4,}", low)[:6] if tok in blob)
        if sc > 0:
            scored.append((sc, t))
    if scored:
        scored.sort(key=lambda x: (-x[0], x[1]["technique_id"]))
        return scored[idx % min(len(scored), 5)][1]
    return plat_techs[idx % len(plat_techs)]


def _build_dataset() -> dict[str, Any]:
    mitre = _load_mitre_mobile()
    maswe = _load_maswe()
    mastg_tests = _load_mastg_collection("tests")
    mastg_techs = _load_mastg_collection("techniques")
    mastg_demos = _load_mastg_collection("demos")
    mobsf = _load_mobsfscan_rules()
    valid_specs = _load_valid_specialists()

    # ------------------------------------------------------------------
    # 1. BUILD 300 METHODOLOGIES (150 Android + 150 iOS)
    # ------------------------------------------------------------------
    methodologies: list[dict[str, Any]] = []
    for plat, offset in (("android", 0), ("ios", 150)):
        plat_label = "Android" if plat == "android" else "iOS"
        items: list[dict[str, Any]] = []
        seen_titles: set[str] = set()

        def _add_m(title: str, dom: str, cwes: list[str], source_ref: str, desc: str, phase: str, mode: str, fp_guard: str) -> None:
            if len(items) >= 150:
                return
            t_clean = _sanitize(title, 150)
            key = f"{plat}:{t_clean.lower()}"
            if not t_clean or key in seen_titles:
                return
            seen_titles.add(key)
            idx = offset + len(items) + 1
            tinfo = TOOLS_BY_PLATFORM_DOMAIN.get((plat, dom), TOOLS_BY_PLATFORM_DOMAIN[(plat, "MASVS-PLATFORM")])
            d3_id, d3_name = D3FEND_BY_DOMAIN.get(dom, ("D3-AL", "Application Hardening"))
            items.append({
                "id": f"MOBM-{idx:03d}",
                "platform": plat,
                "name": f"[{plat_label}] {t_clean}",
                "masvs_domain": dom,
                "cwe_ids": cwes or list(DEFAULT_CWE_BY_DOMAIN.get(dom, ["CWE-284"])),
                "source_ref": source_ref,
                "phase": phase,
                "safety_mode": mode,
                "d3fend_id": d3_id,
                "d3fend_control": d3_name,
                "specialists": _safe_specialists(dom, None, valid_specs),
                "cli_tools": list(tinfo["cli"]),
                "mcp_tools": list(tinfo["mcp"]),
                "description": _sanitize(desc, 450),
                "false_positive_guard": _sanitize(fp_guard, 220),
            })

        # Tier 1: OWASP MASWE Weaknesses (~77 per platform)
        for mw in maswe:
            if plat in mw["platforms"]:
                _add_m(
                    f"{mw['id']}: {mw['title']}",
                    mw["masvs_domain"],
                    mw["cwes"],
                    mw["source_file"],
                    f"Requirement: {mw['requirement']} MASVS: {', '.join(mw['masvs_controls'])}.",
                    "masvs_weakness_verification",
                    "safe_static_plus_lab_verify",
                    f"Confirm concrete {plat_label} data/control flow before flagging {mw['id']}; verify compensating OS/SDK controls.",
                )

        # Tier 2: OWASP MASTG Tests (~51 Android / ~41 iOS)
        for mt in mastg_tests:
            if plat in mt["platforms"] and mt["status"] not in ("deprecated", "placeholder"):
                _add_m(
                    f"{mt['id']}: {mt['title']}",
                    mt["masvs_domain"],
                    list(DEFAULT_CWE_BY_DOMAIN.get(mt["masvs_domain"], ["CWE-284"])),
                    mt["source_file"],
                    mt["summary"] or f"Execute OWASP {mt['id']} verification steps cleanly for {plat_label}.",
                    "mastg_test_execution",
                    "safe_static" if "static" in mt["title"].lower() else "lab_verified_hybrid",
                    f"Cross-verify static {mt['id']} sink findings with actual reachable caller paths or runtime observation.",
                )

        # Tier 3: MobSFscan SAST / Pattern Rules (Java/Kotlin Android, Swift/ObjC/BestPractices iOS)
        for rule in mobsf.get(plat, []):
            _add_m(
                f"SAST Audit ({rule['lang']}): {rule['title']}",
                rule["masvs_domain"],
                rule["cwes"],
                f"mobsfscan/{rule['lang']}/{rule['source_file']}#{rule['rule_id']}",
                f"Semgrep/libsast pattern verification rule `{rule['rule_id']}` targeting {plat_label} {rule['masvs_domain']}.",
                "sast_code_audit",
                "safe_static",
                "Inspect surrounding guard checks, constants, and build flavor (#if DEBUG / BuildConfig.DEBUG).",
            )

        # Tier 4 (if still <150): Tool-focused + MASTG-TECH verification methodologies
        focus_list = _ANDROID_TOOL_FOCUS if plat == "android" else _IOS_TOOL_FOCUS
        for title, dom, cwe, desc, _tools in focus_list:
            _add_m(
                title,
                dom,
                [cwe],
                f"strix_mobile_{plat}_focus",
                desc,
                "platform_artifact_verification",
                "safe_static_plus_lab_verify",
                f"Confirm actual artifact evidence on {plat_label} package rather than missing optional hardening flags alone.",
            )
        for mtech in mastg_techs:
            if plat in mtech["platforms"]:
                _add_m(
                    f"Verification via {mtech['id']}: {mtech['title']}",
                    mtech["masvs_domain"],
                    list(DEFAULT_CWE_BY_DOMAIN.get(mtech["masvs_domain"], ["CWE-284"])),
                    mtech["source_file"],
                    mtech["summary"] or f"Structured {plat_label} assessment via {mtech['id']}.",
                    "technique_verification",
                    "lab_verified_hybrid",
                    "Require reproducible command output and benign-vs-vulnerable differential observation.",
                )

        assert len(items) == 150, f"Expected 150 {plat} methodologies, got {len(items)}"
        methodologies.extend(items)

    # ------------------------------------------------------------------
    # 2. BUILD 300 TTPs & TACTICS (150 Android + 150 iOS, strict STIX IDs)
    # ------------------------------------------------------------------
    ttps: list[dict[str, Any]] = []
    mitre_techs = mitre["techniques"]
    for plat, offset in (("android", 0), ("ios", 150)):
        plat_label = "Android" if plat == "android" else "iOS"
        plat_methods = [m for m in methodologies if m["platform"] == plat]
        items: list[dict[str, Any]] = []
        seen_names: set[str] = set()

        def _add_ttp(
            name: str,
            tech: dict[str, Any],
            dom: str,
            source_ref: str,
            summary: str,
            detection_rule: str,
            cwes: list[str] | None = None,
            method_ref: dict[str, Any] | None = None,
        ) -> None:
            if len(items) >= 150:
                return
            t_clean = _sanitize(name, 150)
            key = f"{plat}:{t_clean.lower()}"
            if not t_clean or key in seen_names:
                return
            seen_names.add(key)
            idx = offset + len(items) + 1
            tactic_obj = (tech.get("tactics") or [{"tactic_id": "TA0041", "name": "Execution"}])[0]
            tac_id = tactic_obj["tactic_id"]
            tac_name = tactic_obj["name"]
            tac_dom, tac_specs = TACTIC_DOMAIN_MAP.get(tac_id, (dom, ["AG-05-B", "AG-12"]))
            eff_dom = dom or tac_dom
            d3_id, d3_name = D3FEND_BY_DOMAIN.get(eff_dom, ("D3-DA", "Runtime Tamper & Behavioral Detection"))
            mit_list = tech.get("mitigations") or []
            mit_id = mit_list[0]["mitigation_id"] if mit_list else "M1013"
            mit_name = mit_list[0]["name"] if mit_list else "Application Developer Guidance"
            m_obj = method_ref or plat_methods[(idx - 1) % len(plat_methods)]
            tinfo = TOOLS_BY_PLATFORM_DOMAIN.get((plat, eff_dom), TOOLS_BY_PLATFORM_DOMAIN[(plat, "MASVS-PLATFORM")])
            items.append({
                "ttp_id": f"MOBTTP-{idx:03d}",
                "platform": plat,
                "name": f"[{plat_label}] {t_clean}",
                "mitre_technique_id": tech["technique_id"],
                "mitre_technique_name": tech["name"],
                "tactic_id": tac_id,
                "tactic_name": tac_name,
                "mitigation_id": mit_id,
                "mitigation_name": mit_name,
                "d3fend_id": d3_id,
                "d3fend_countermeasure": d3_name,
                "masvs_domain": eff_dom,
                "cwe_ids": cwes or m_obj["cwe_ids"],
                "mobile_methodology_id": m_obj["id"],
                "specialists": _safe_specialists(eff_dom, tac_specs, valid_specs),
                "cli_tools": list(tinfo["cli"]),
                "mcp_tools": list(tinfo["mcp"]),
                "advisory_only": True,
                "source_ref": source_ref,
                "summary": _sanitize(summary, 420),
                "detection_rule": _sanitize(detection_rule, 260),
            })

        # Tier 1: Direct active MITRE ATT&CK Mobile Techniques for platform (123 Android / 90 iOS)
        for idx_t, tech in enumerate(mitre_techs):
            if plat not in (tech.get("platforms") or []):
                continue
            tac_id = (tech.get("tactics") or [{"tactic_id": "TA0041"}])[0]["tactic_id"]
            dom = TACTIC_DOMAIN_MAP.get(tac_id, ("MASVS-PLATFORM", []))[0]
            _add_ttp(
                f"{tech['technique_id']} {tech['name']}",
                tech,
                dom,
                f"mitre_mobile_attack.json#{tech['technique_id']}",
                tech["description"] or f"MITRE ATT&CK Mobile {tech['technique_id']} ({tech['name']}) defensive analysis.",
                f"Audit telemetry, manifest/entitlements, API hooks, and MASVS controls defending against {tech['technique_id']}.",
            )

        # Tier 2: Authentic OWASP MASWE Threat Scenarios grounded in parent MITRE Mobile Technique
        for idx_mw, mw in enumerate(maswe):
            if plat not in mw["platforms"]:
                continue
            parent_tech = _pick_valid_tech_for_scenario(plat, mw["masvs_domain"], mw["title"], mitre_techs, idx_mw)
            m_match = next((m for m in plat_methods if mw["id"] in m["name"]), None)
            _add_ttp(
                f"{mw['id']} Threat Vector: {mw['title']}",
                parent_tech,
                mw["masvs_domain"],
                mw["source_file"],
                f"MAS-THREAT scenario mapped under MITRE {parent_tech['technique_id']} ({parent_tech['name']}): {mw['requirement']}",
                f"Verify static sinks + authorized lab proof-of-concept reproducibility for {mw['id']} before reporting.",
                cwes=mw["cwes"],
                method_ref=m_match,
            )

        # Tier 3: Platform hardening & runtime tactic scenarios if still <150 (e.g., iOS gap fill)
        focus_list = _ANDROID_TOOL_FOCUS if plat == "android" else _IOS_TOOL_FOCUS
        for idx_f, (title, dom, cwe, desc, _tools) in enumerate(focus_list):
            parent_tech = _pick_valid_tech_for_scenario(plat, dom, title, mitre_techs, idx_f + 7)
            _add_ttp(
                f"Threat Scenario — {title}",
                parent_tech,
                dom,
                f"mobile_300_{plat}_tactic",
                desc,
                f"Correlate tool telemetry with MITRE {parent_tech['technique_id']} ({parent_tech['name']}) & {cwe}.",
                cwes=[cwe],
            )

        assert len(items) == 150, f"Expected 150 {plat} TTPs, got {len(items)}"
        ttps.extend(items)

    # ------------------------------------------------------------------
    # 3. BUILD 300 SECURITY SKILLS (150 Android + 150 iOS)
    # ------------------------------------------------------------------
    skills: list[dict[str, Any]] = []
    for plat, offset in (("android", 0), ("ios", 150)):
        plat_label = "Android" if plat == "android" else "iOS"
        plat_methods = [m for m in methodologies if m["platform"] == plat]
        plat_ttps = [t for t in ttps if t["platform"] == plat]
        items: list[dict[str, Any]] = []
        seen_titles: set[str] = set()

        def _add_skill(
            title: str,
            dom: str,
            source_ref: str,
            summary: str,
            cwes: list[str] | None = None,
            extra_tools: list[str] | None = None,
        ) -> None:
            if len(items) >= 150:
                return
            t_clean = _sanitize(title, 150)
            key = f"{plat}:{t_clean.lower()}"
            if not t_clean or key in seen_titles:
                return
            seen_titles.add(key)
            idx = offset + len(items) + 1
            sid = f"MOBSKL-{idx:03d}"
            slug = re.sub(r"[^a-z0-9]+", "-", t_clean.lower()).strip("-")[:56]
            slug = f"{plat}-{idx:03d}-{slug}"
            tinfo = TOOLS_BY_PLATFORM_DOMAIN.get((plat, dom), TOOLS_BY_PLATFORM_DOMAIN[(plat, "MASVS-PLATFORM")])
            tools = list(dict.fromkeys((extra_tools or []) + tinfo["cli"]))[:8]
            m_obj = next((m for m in plat_methods if m["masvs_domain"] == dom), plat_methods[(idx - 1) % len(plat_methods)])
            ttp_obj = next((t for t in plat_ttps if t["masvs_domain"] == dom), plat_ttps[(idx - 1) % len(plat_ttps)])
            eff_cwes = cwes or m_obj["cwe_ids"]
            items.append({
                "skill_id": sid,
                "slug": slug,
                "platform": plat,
                "title": f"[{plat_label}] {t_clean}",
                "masvs_domain": dom,
                "cwe_ids": eff_cwes,
                "mitre_tactic_id": ttp_obj["tactic_id"],
                "mitre_technique_id": ttp_obj["mitre_technique_id"],
                "d3fend_id": m_obj["d3fend_id"],
                "methodology_id": m_obj["id"],
                "ttp_id": ttp_obj["ttp_id"],
                "specialists": _safe_specialists(dom, None, valid_specs),
                "cli_tools": tools,
                "mcp_tools": list(tinfo["mcp"]),
                "source_ref": source_ref,
                "summary": _sanitize(summary, 420),
            })

        # Tier 1: Platform & Generic OWASP MASTG Techniques (80+13 Android, 76+13 iOS)
        for mtech in mastg_techs:
            if plat in mtech["platforms"]:
                _add_skill(
                    f"{mtech['id']}: {mtech['title']}",
                    mtech["masvs_domain"],
                    mtech["source_file"],
                    mtech["summary"] or f"Apply OWASP {mtech['id']} {plat_label} analysis workflow.",
                )

        # Tier 2: OWASP MASTG Practical Demos (96 Android / 63 iOS)
        for mdemo in mastg_demos:
            if plat in mdemo["platforms"]:
                _add_skill(
                    f"{mdemo['id']}: {mdemo['title']}",
                    mdemo["masvs_domain"],
                    mdemo["source_file"],
                    mdemo["summary"] or f"Hands-on verification procedure anchored in {mdemo['id']}.",
                )

        # Tier 3: Dedicated CLI tool & SAST practical skill cards (guarantees exact 150)
        for title, dom, cwe, desc, tl in (_ANDROID_TOOL_FOCUS if plat == "android" else _IOS_TOOL_FOCUS):
            _add_skill(title, dom, f"strix_mobile_tool_skill_{plat}", desc, cwes=[cwe], extra_tools=tl)
        for rule in mobsf.get(plat, []):
            _add_skill(
                f"SAST Skill ({rule['lang']}): {rule['title']}",
                rule["masvs_domain"],
                f"mobsfscan/{rule['lang']}/{rule['source_file']}#{rule['rule_id']}",
                f"Apply MobSFscan rule `{rule['rule_id']}` on {plat_label} source files and verify sink reachability.",
                cwes=rule["cwes"],
                extra_tools=["mobsfscan", "semgrep"],
            )

        assert len(items) == 150, f"Expected 150 {plat} skills, got {len(items)}"
        skills.extend(items)

    # ------------------------------------------------------------------
    # 4. BUILD BIDIRECTIONAL CROSSWALK (300 Links across Method/TTP/Skill/Agent)
    # ------------------------------------------------------------------
    crosswalk: list[dict[str, Any]] = []
    for idx in range(300):
        m = methodologies[idx]
        ttp = ttps[idx]
        sk = skills[idx]
        crosswalk.append({
            "crosswalk_id": f"MOBX-{idx + 1:03d}",
            "platform": m["platform"],
            "masvs_domain": m["masvs_domain"],
            "methodology_id": m["id"],
            "ttp_id": ttp["ttp_id"],
            "skill_id": sk["skill_id"],
            "tactic_id": ttp["tactic_id"],
            "mitre_technique_id": ttp["mitre_technique_id"],
            "d3fend_id": m["d3fend_id"],
            "cwe_ids": m["cwe_ids"],
            "specialists": sorted(set(m["specialists"]) | set(ttp["specialists"])),
            "cli_tools": m["cli_tools"],
            "mcp_tools": m["mcp_tools"],
        })

    awesome_android = _clean_awesome_links("android-security-awesome", limit=80)
    awesome_ios = _clean_awesome_links("osx-and-ios-security-awesome", limit=80)

    return {
        "tactics": sorted(mitre["tactics_by_id"].values(), key=lambda x: x["tactic_id"]),
        "mitigations": mitre["mitigations"],
        "methodologies": methodologies,
        "ttps": ttps,
        "skills": skills,
        "crosswalk": crosswalk,
        "awesome_refs": {"android": awesome_android, "ios": awesome_ios},
    }


def _write_skill_markdown(sk: dict[str, Any]) -> Path:
    sub = MOBILE_300_SKILLS_DIR / sk["platform"]
    sub.mkdir(parents=True, exist_ok=True)
    out_path = sub / f"{sk['skill_id']}_{sk['slug']}.md"
    content = (
        f"---\n"
        f"id: {sk['skill_id']}\n"
        f"slug: {sk['slug']}\n"
        f"platform: {sk['platform']}\n"
        f"masvs_domain: {sk['masvs_domain']}\n"
        f"mitre_tactic: {sk['mitre_tactic_id']}\n"
        f"mitre_technique: {sk['mitre_technique_id']}\n"
        f"d3fend: {sk['d3fend_id']}\n"
        f"methodology: {sk['methodology_id']}\n"
        f"ttp: {sk['ttp_id']}\n"
        f"cwes: {json.dumps(sk['cwe_ids'])}\n"
        f"specialists: {json.dumps(sk['specialists'])}\n"
        f"cli_tools: {json.dumps(sk['cli_tools'])}\n"
        f"mcp_tools: {json.dumps(sk['mcp_tools'])}\n"
        f"---\n\n"
        f"# {sk['title']}\n\n"
        f"**Summary:** {sk['summary']}\n\n"
        f"- **Source Reference:** `{sk['source_ref']}`\n"
        f"- **Mapped Specialists:** {', '.join(sk['specialists'])}\n"
        f"- **Recommended CLI Tools:** {', '.join(sk['cli_tools'])}\n"
        f"- **Recommended MCP Tools:** {', '.join(sk['mcp_tools'])}\n"
        f"- **Verification Policy:** Static evidence first; runtime ADB/Frida/Objection/pymobiledevice3 actions require explicit authorized scope or local lab target.\n"
    )
    out_path.write_text(content, encoding="utf-8")
    return out_path


def build_mobile_300_database(force: bool = False) -> dict[str, Any]:
    if not force and MOBILE_300_DB_PATH.is_file():
        try:
            con = sqlite3.connect(f"file:{MOBILE_300_DB_PATH}?mode=ro", uri=True)
            cnt_m = con.execute("SELECT COUNT(*) FROM mobile_methodologies").fetchone()[0]
            cnt_t = con.execute("SELECT COUNT(*) FROM mobile_ttps").fetchone()[0]
            cnt_s = con.execute("SELECT COUNT(*) FROM mobile_skills").fetchone()[0]
            con.close()
            if cnt_m == 300 and cnt_t == 300 and cnt_s == 300:
                return {"ok": True, "rebuilt": False, "methodologies": cnt_m, "ttps": cnt_t, "skills": cnt_s}
        except Exception:
            pass

    ds = _build_dataset()
    MOBILE_300_DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    MOBILE_300_SKILLS_DIR.mkdir(parents=True, exist_ok=True)
    tmp_db = MOBILE_300_DB_PATH.with_suffix(".db.tmp")
    if tmp_db.exists():
        tmp_db.unlink()

    # Clear old skill cards cleanly before regenerating exact 300 files
    for pdir in ("android", "ios"):
        d = MOBILE_300_SKILLS_DIR / pdir
        if d.is_dir():
            for oldf in d.glob("MOBSKL-*.md"):
                oldf.unlink()

    con = sqlite3.connect(str(tmp_db))
    try:
        con.execute("PRAGMA journal_mode=WAL")
        con.execute("PRAGMA synchronous=NORMAL")
        con.executescript(
            """
            CREATE TABLE mobile_tactics (
                tactic_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                shortname TEXT NOT NULL,
                masvs_domain TEXT NOT NULL,
                specialists_json TEXT NOT NULL,
                description TEXT NOT NULL
            );
            CREATE TABLE mobile_mitigations (
                mitigation_id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                description TEXT NOT NULL
            );
            CREATE TABLE mobile_methodologies (
                id TEXT PRIMARY KEY,
                platform TEXT NOT NULL,
                name TEXT NOT NULL,
                masvs_domain TEXT NOT NULL,
                cwe_ids_json TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                phase TEXT NOT NULL,
                safety_mode TEXT NOT NULL,
                d3fend_id TEXT NOT NULL,
                d3fend_control TEXT NOT NULL,
                specialists_json TEXT NOT NULL,
                cli_tools_json TEXT NOT NULL,
                mcp_tools_json TEXT NOT NULL,
                description TEXT NOT NULL,
                false_positive_guard TEXT NOT NULL
            );
            CREATE TABLE mobile_ttps (
                ttp_id TEXT PRIMARY KEY,
                platform TEXT NOT NULL,
                name TEXT NOT NULL,
                mitre_technique_id TEXT NOT NULL,
                mitre_technique_name TEXT NOT NULL,
                tactic_id TEXT NOT NULL,
                tactic_name TEXT NOT NULL,
                mitigation_id TEXT NOT NULL,
                mitigation_name TEXT NOT NULL,
                d3fend_id TEXT NOT NULL,
                d3fend_countermeasure TEXT NOT NULL,
                masvs_domain TEXT NOT NULL,
                cwe_ids_json TEXT NOT NULL,
                mobile_methodology_id TEXT NOT NULL,
                specialists_json TEXT NOT NULL,
                cli_tools_json TEXT NOT NULL,
                mcp_tools_json TEXT NOT NULL,
                advisory_only INTEGER NOT NULL,
                source_ref TEXT NOT NULL,
                summary TEXT NOT NULL,
                detection_rule TEXT NOT NULL
            );
            CREATE TABLE mobile_skills (
                skill_id TEXT PRIMARY KEY,
                slug TEXT UNIQUE NOT NULL,
                platform TEXT NOT NULL,
                title TEXT NOT NULL,
                masvs_domain TEXT NOT NULL,
                cwe_ids_json TEXT NOT NULL,
                mitre_tactic_id TEXT NOT NULL,
                mitre_technique_id TEXT NOT NULL,
                d3fend_id TEXT NOT NULL,
                methodology_id TEXT NOT NULL,
                ttp_id TEXT NOT NULL,
                specialists_json TEXT NOT NULL,
                cli_tools_json TEXT NOT NULL,
                mcp_tools_json TEXT NOT NULL,
                source_ref TEXT NOT NULL,
                summary TEXT NOT NULL,
                file_path TEXT NOT NULL
            );
            CREATE TABLE mobile_crosswalk (
                crosswalk_id TEXT PRIMARY KEY,
                platform TEXT NOT NULL,
                masvs_domain TEXT NOT NULL,
                methodology_id TEXT NOT NULL,
                ttp_id TEXT NOT NULL,
                skill_id TEXT NOT NULL,
                tactic_id TEXT NOT NULL,
                mitre_technique_id TEXT NOT NULL,
                d3fend_id TEXT NOT NULL,
                cwe_ids_json TEXT NOT NULL,
                specialists_json TEXT NOT NULL,
                cli_tools_json TEXT NOT NULL,
                mcp_tools_json TEXT NOT NULL
            );
            CREATE TABLE mobile_awesome_refs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                platform TEXT NOT NULL,
                repo TEXT NOT NULL,
                section TEXT NOT NULL,
                label TEXT NOT NULL,
                url TEXT NOT NULL
            );
            CREATE VIRTUAL TABLE mobile_300_fts USING fts5(
                kind,
                record_id,
                platform,
                masvs_domain,
                title,
                body,
                tags
            );
            """
        )

        for tac in ds["tactics"]:
            tdm, tspecs = TACTIC_DOMAIN_MAP.get(tac["tactic_id"], ("MASVS-PLATFORM", ["AG-05-B"]))
            con.execute(
                "INSERT INTO mobile_tactics VALUES (?,?,?,?,?,?)",
                (tac["tactic_id"], tac["name"], tac["shortname"], tdm, json.dumps(tspecs), tac["description"]),
            )
        for mit in ds["mitigations"]:
            con.execute("INSERT INTO mobile_mitigations VALUES (?,?,?)", (mit["mitigation_id"], mit["name"], mit["description"]))

        for m in ds["methodologies"]:
            con.execute(
                "INSERT INTO mobile_methodologies VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    m["id"], m["platform"], m["name"], m["masvs_domain"], json.dumps(m["cwe_ids"]),
                    m["source_ref"], m["phase"], m["safety_mode"], m["d3fend_id"], m["d3fend_control"],
                    json.dumps(m["specialists"]), json.dumps(m["cli_tools"]), json.dumps(m["mcp_tools"]),
                    m["description"], m["false_positive_guard"],
                ),
            )
            tags = " ".join(m["cwe_ids"] + m["specialists"] + m["cli_tools"] + m["mcp_tools"] + [m["d3fend_id"], m["masvs_domain"]])
            con.execute(
                "INSERT INTO mobile_300_fts VALUES (?,?,?,?,?,?,?)",
                ("methodology", m["id"], m["platform"], m["masvs_domain"], m["name"], f"{m['description']} {m['false_positive_guard']}", tags),
            )

        for t in ds["ttps"]:
            con.execute(
                "INSERT INTO mobile_ttps VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    t["ttp_id"], t["platform"], t["name"], t["mitre_technique_id"], t["mitre_technique_name"],
                    t["tactic_id"], t["tactic_name"], t["mitigation_id"], t["mitigation_name"],
                    t["d3fend_id"], t["d3fend_countermeasure"], t["masvs_domain"], json.dumps(t["cwe_ids"]),
                    t["mobile_methodology_id"], json.dumps(t["specialists"]), json.dumps(t["cli_tools"]),
                    json.dumps(t["mcp_tools"]), 1, t["source_ref"], t["summary"], t["detection_rule"],
                ),
            )
            tags = " ".join(t["cwe_ids"] + t["specialists"] + t["cli_tools"] + [t["tactic_id"], t["tactic_name"], t["mitre_technique_id"], t["d3fend_id"]])
            con.execute(
                "INSERT INTO mobile_300_fts VALUES (?,?,?,?,?,?,?)",
                ("ttp", t["ttp_id"], t["platform"], t["masvs_domain"], t["name"], f"{t['summary']} {t['detection_rule']}", tags),
            )

        for sk in ds["skills"]:
            md_path = _write_skill_markdown(sk)
            con.execute(
                "INSERT INTO mobile_skills VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    sk["skill_id"], sk["slug"], sk["platform"], sk["title"], sk["masvs_domain"],
                    json.dumps(sk["cwe_ids"]), sk["mitre_tactic_id"], sk["mitre_technique_id"],
                    sk["d3fend_id"], sk["methodology_id"], sk["ttp_id"],
                    json.dumps(sk["specialists"]), json.dumps(sk["cli_tools"]), json.dumps(sk["mcp_tools"]),
                    sk["source_ref"], sk["summary"], str(md_path),
                ),
            )
            tags = " ".join(sk["cwe_ids"] + sk["specialists"] + sk["cli_tools"] + sk["mcp_tools"] + [sk["mitre_tactic_id"], sk["mitre_technique_id"], sk["masvs_domain"]])
            con.execute(
                "INSERT INTO mobile_300_fts VALUES (?,?,?,?,?,?,?)",
                ("skill", sk["skill_id"], sk["platform"], sk["masvs_domain"], sk["title"], sk["summary"], tags),
            )

        for x in ds["crosswalk"]:
            con.execute(
                "INSERT INTO mobile_crosswalk VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    x["crosswalk_id"], x["platform"], x["masvs_domain"], x["methodology_id"], x["ttp_id"],
                    x["skill_id"], x["tactic_id"], x["mitre_technique_id"], x["d3fend_id"],
                    json.dumps(x["cwe_ids"]), json.dumps(x["specialists"]),
                    json.dumps(x["cli_tools"]), json.dumps(x["mcp_tools"]),
                ),
            )

        for plat_k, refs in ds["awesome_refs"].items():
            for r in refs:
                con.execute(
                    "INSERT INTO mobile_awesome_refs(platform, repo, section, label, url) VALUES (?,?,?,?,?)",
                    (plat_k, r["repo"], r["section"], r["label"], r["url"]),
                )

        con.commit()
    finally:
        con.close()

    os.replace(tmp_db, MOBILE_300_DB_PATH)
    return {
        "ok": True,
        "rebuilt": True,
        "db_path": str(MOBILE_300_DB_PATH),
        "methodologies": len(ds["methodologies"]),
        "ttps": len(ds["ttps"]),
        "skills": len(ds["skills"]),
        "crosswalk": len(ds["crosswalk"]),
        "tactics": len(ds["tactics"]),
        "mitigations": len(ds["mitigations"]),
    }


def ensure_mobile_300_built() -> None:
    if not MOBILE_300_DB_PATH.is_file():
        build_mobile_300_database(force=True)


def _ro_conn() -> sqlite3.Connection:
    ensure_mobile_300_built()
    con = sqlite3.connect(f"file:{MOBILE_300_DB_PATH}?mode=ro", uri=True)
    con.row_factory = sqlite3.Row
    return con


def _row_to_method(r: sqlite3.Row) -> dict[str, Any]:
    return {
        "id": r["id"],
        "platform": r["platform"],
        "name": r["name"],
        "masvs_domain": r["masvs_domain"],
        "cwe_ids": json.loads(r["cwe_ids_json"]),
        "source_ref": r["source_ref"],
        "phase": r["phase"],
        "safety_mode": r["safety_mode"],
        "d3fend_id": r["d3fend_id"],
        "d3fend_control": r["d3fend_control"],
        "specialists": json.loads(r["specialists_json"]),
        "cli_tools": json.loads(r["cli_tools_json"]),
        "mcp_tools": json.loads(r["mcp_tools_json"]),
        "description": r["description"],
        "false_positive_guard": r["false_positive_guard"],
    }


def _row_to_ttp(r: sqlite3.Row) -> dict[str, Any]:
    return {
        "ttp_id": r["ttp_id"],
        "platform": r["platform"],
        "name": r["name"],
        "mitre_technique_id": r["mitre_technique_id"],
        "mitre_technique_name": r["mitre_technique_name"],
        "tactic_id": r["tactic_id"],
        "tactic_name": r["tactic_name"],
        "mitigation_id": r["mitigation_id"],
        "mitigation_name": r["mitigation_name"],
        "d3fend_id": r["d3fend_id"],
        "d3fend_countermeasure": r["d3fend_countermeasure"],
        "masvs_domain": r["masvs_domain"],
        "cwe_ids": json.loads(r["cwe_ids_json"]),
        "mobile_methodology_id": r["mobile_methodology_id"],
        "specialists": json.loads(r["specialists_json"]),
        "cli_tools": json.loads(r["cli_tools_json"]),
        "mcp_tools": json.loads(r["mcp_tools_json"]),
        "advisory_only": bool(r["advisory_only"]),
        "source_ref": r["source_ref"],
        "summary": r["summary"],
        "detection_rule": r["detection_rule"],
    }


def _row_to_skill(r: sqlite3.Row) -> dict[str, Any]:
    return {
        "skill_id": r["skill_id"],
        "slug": r["slug"],
        "platform": r["platform"],
        "title": r["title"],
        "masvs_domain": r["masvs_domain"],
        "cwe_ids": json.loads(r["cwe_ids_json"]),
        "mitre_tactic_id": r["mitre_tactic_id"],
        "mitre_technique_id": r["mitre_technique_id"],
        "d3fend_id": r["d3fend_id"],
        "methodology_id": r["methodology_id"],
        "ttp_id": r["ttp_id"],
        "specialists": json.loads(r["specialists_json"]),
        "cli_tools": json.loads(r["cli_tools_json"]),
        "mcp_tools": json.loads(r["mcp_tools_json"]),
        "source_ref": r["source_ref"],
        "summary": r["summary"],
        "file_path": r["file_path"],
    }


def _score_filter_rows(rows: list[dict[str, Any]], query: str, text_fields: tuple[str, ...], specialist_id: str, limit: int) -> list[dict[str, Any]]:
    toks = [t for t in re.findall(r"[a-z0-9_\-]{2,}", (query or "").lower()) if t not in ("the", "and", "for", "with")]
    sp_up = (specialist_id or "").strip().upper()
    scored: list[tuple[int, dict[str, Any]]] = []
    for item in rows:
        if sp_up and sp_up not in [s.upper() for s in item.get("specialists", [])]:
            continue
        if not toks:
            scored.append((1, item))
            continue
        blob = " ".join(
            json.dumps(item.get(f, "")) if isinstance(item.get(f), (list, dict)) else str(item.get(f, ""))
            for f in text_fields
        ).lower()
        sc = sum(3 if f" {t}" in f" {blob}" else 1 for t in toks if t in blob)
        if sc > 0:
            scored.append((sc, item))
    scored.sort(key=lambda x: -x[0])
    return [x[1] for x in scored[:max(1, min(limit, 50))]]


def search_mobile_300_methodologies(query: str = "", *, platform: str = "", masvs_domain: str = "", specialist_id: str = "", limit: int = 10) -> list[dict[str, Any]]:
    con = _ro_conn()
    try:
        sql = "SELECT * FROM mobile_methodologies WHERE 1=1"
        params: list[Any] = []
        if platform.lower() in ("android", "ios"):
            sql += " AND platform = ?"
            params.append(platform.lower())
        if masvs_domain:
            sql += " AND UPPER(masvs_domain) = ?"
            params.append(masvs_domain.strip().upper())
        rows = [_row_to_method(r) for r in con.execute(sql, params).fetchall()]
    finally:
        con.close()
    return _score_filter_rows(rows, query, ("id", "name", "masvs_domain", "cwe_ids", "specialists", "cli_tools", "description"), specialist_id, limit)


def search_mobile_300_ttps(query: str = "", *, platform: str = "", tactic_id: str = "", specialist_id: str = "", limit: int = 10) -> list[dict[str, Any]]:
    con = _ro_conn()
    try:
        sql = "SELECT * FROM mobile_ttps WHERE 1=1"
        params: list[Any] = []
        if platform.lower() in ("android", "ios"):
            sql += " AND platform = ?"
            params.append(platform.lower())
        if tactic_id:
            sql += " AND UPPER(tactic_id) = ?"
            params.append(tactic_id.strip().upper())
        rows = [_row_to_ttp(r) for r in con.execute(sql, params).fetchall()]
    finally:
        con.close()
    return _score_filter_rows(rows, query, ("ttp_id", "name", "mitre_technique_id", "mitre_technique_name", "tactic_id", "tactic_name", "cwe_ids", "specialists", "cli_tools", "summary"), specialist_id, limit)


def search_mobile_300_skills(query: str = "", *, platform: str = "", masvs_domain: str = "", specialist_id: str = "", limit: int = 10) -> list[dict[str, Any]]:
    con = _ro_conn()
    try:
        sql = "SELECT * FROM mobile_skills WHERE 1=1"
        params: list[Any] = []
        if platform.lower() in ("android", "ios"):
            sql += " AND platform = ?"
            params.append(platform.lower())
        if masvs_domain:
            sql += " AND UPPER(masvs_domain) = ?"
            params.append(masvs_domain.strip().upper())
        rows = [_row_to_skill(r) for r in con.execute(sql, params).fetchall()]
    finally:
        con.close()
    return _score_filter_rows(rows, query, ("skill_id", "slug", "title", "masvs_domain", "mitre_technique_id", "cwe_ids", "specialists", "cli_tools", "summary"), specialist_id, limit)


def search_mobile_300_all(query: str = "", *, platform: str = "", specialist_id: str = "", limit: int = 8) -> dict[str, Any]:
    lim = max(1, min(int(limit or 8), 25))
    return {
        "ok": True,
        "query": query,
        "platform": platform or "all",
        "methodologies": search_mobile_300_methodologies(query, platform=platform, specialist_id=specialist_id, limit=lim),
        "ttps": search_mobile_300_ttps(query, platform=platform, specialist_id=specialist_id, limit=lim),
        "skills": search_mobile_300_skills(query, platform=platform, specialist_id=specialist_id, limit=lim),
    }


def lookup_mobile_300_id(item_id: str) -> dict[str, Any]:
    target = (item_id or "").strip().upper()
    if not target:
        return {"found": False, "error": "empty_id"}
    con = _ro_conn()
    try:
        r = con.execute("SELECT * FROM mobile_methodologies WHERE UPPER(id) = ?", (target,)).fetchone()
        if r:
            return {"found": True, "kind": "methodology", "record": _row_to_method(r)}
        r = con.execute("SELECT * FROM mobile_ttps WHERE UPPER(ttp_id) = ? OR UPPER(mitre_technique_id) = ?", (target, target)).fetchone()
        if r:
            return {"found": True, "kind": "ttp", "record": _row_to_ttp(r)}
        r = con.execute("SELECT * FROM mobile_skills WHERE UPPER(skill_id) = ? OR UPPER(slug) = ?", (target, target)).fetchone()
        if r:
            return {"found": True, "kind": "skill", "record": _row_to_skill(r)}
        r = con.execute("SELECT * FROM mobile_tactics WHERE UPPER(tactic_id) = ?", (target,)).fetchone()
        if r:
            return {"found": True, "kind": "tactic", "record": dict(r)}
    finally:
        con.close()
    return {"found": False, "id": target}


def get_mobile_300_stats() -> dict[str, Any]:
    con = _ro_conn()
    try:
        m_tot = con.execute("SELECT COUNT(*) FROM mobile_methodologies").fetchone()[0]
        m_and = con.execute("SELECT COUNT(*) FROM mobile_methodologies WHERE platform='android'").fetchone()[0]
        m_ios = con.execute("SELECT COUNT(*) FROM mobile_methodologies WHERE platform='ios'").fetchone()[0]
        t_tot = con.execute("SELECT COUNT(*) FROM mobile_ttps").fetchone()[0]
        t_and = con.execute("SELECT COUNT(*) FROM mobile_ttps WHERE platform='android'").fetchone()[0]
        t_ios = con.execute("SELECT COUNT(*) FROM mobile_ttps WHERE platform='ios'").fetchone()[0]
        s_tot = con.execute("SELECT COUNT(*) FROM mobile_skills").fetchone()[0]
        s_and = con.execute("SELECT COUNT(*) FROM mobile_skills WHERE platform='android'").fetchone()[0]
        s_ios = con.execute("SELECT COUNT(*) FROM mobile_skills WHERE platform='ios'").fetchone()[0]
        x_tot = con.execute("SELECT COUNT(*) FROM mobile_crosswalk").fetchone()[0]
        tac_tot = con.execute("SELECT COUNT(*) FROM mobile_tactics").fetchone()[0]
        mit_tot = con.execute("SELECT COUNT(*) FROM mobile_mitigations").fetchone()[0]
        spec_set: set[str] = set()
        tool_set: set[str] = set()
        for r in con.execute("SELECT specialists_json, cli_tools_json FROM mobile_crosswalk").fetchall():
            spec_set.update(json.loads(r[0]))
            tool_set.update(json.loads(r[1]))
        tactic_rows = [dict(r) for r in con.execute(
            "SELECT t.tactic_id, t.name, COUNT(p.ttp_id) AS ttp_count FROM mobile_tactics t LEFT JOIN mobile_ttps p ON t.tactic_id = p.tactic_id GROUP BY t.tactic_id ORDER BY t.tactic_id"
        ).fetchall()]
    finally:
        con.close()
    return {
        "ok": True,
        "db_path": str(MOBILE_300_DB_PATH),
        "skills_dir": str(MOBILE_300_SKILLS_DIR),
        "methodologies": {"total": m_tot, "android": m_and, "ios": m_ios},
        "ttps": {"total": t_tot, "android": t_and, "ios": t_ios},
        "skills": {"total": s_tot, "android": s_and, "ios": s_ios},
        "crosswalk_links": x_tot,
        "mitre_mobile_tactics": tac_tot,
        "mitre_mobile_mitigations": mit_tot,
        "mapped_specialists_count": len(spec_set),
        "mapped_specialists": sorted(spec_set),
        "mapped_cli_tools_count": len(tool_set),
        "mapped_cli_tools": sorted(tool_set),
        "tactic_distribution": tactic_rows,
    }


def audit_mobile_300_integrity() -> dict[str, Any]:
    con = _ro_conn()
    try:
        qc = con.execute("PRAGMA quick_check").fetchone()[0]
        mitre = _load_mitre_mobile()
        valid_mitre_ids = {t["technique_id"] for t in mitre["techniques"]}
        valid_tactic_ids = set(mitre["tactics_by_id"].keys())
        valid_specs = _load_valid_specialists()

        m_rows = con.execute("SELECT * FROM mobile_methodologies").fetchall()
        t_rows = con.execute("SELECT * FROM mobile_ttps").fetchall()
        s_rows = con.execute("SELECT * FROM mobile_skills").fetchall()

        bad_mitre = [r["ttp_id"] for r in t_rows if r["mitre_technique_id"] not in valid_mitre_ids or r["tactic_id"] not in valid_tactic_ids]
        bad_specs = [
            r["crosswalk_id"]
            for r in con.execute("SELECT crosswalk_id, specialists_json FROM mobile_crosswalk").fetchall()
            if any(s not in valid_specs for s in json.loads(r["specialists_json"]))
        ]
        dup_m = len(m_rows) - len({r["name"].lower() for r in m_rows})
        dup_t = len(t_rows) - len({r["name"].lower() for r in t_rows})
        dup_s = len(s_rows) - len({r["title"].lower() for r in s_rows})

        inj_hits = 0
        sec_hits = 0
        for r in m_rows:
            blob = f"{r['name']}\n{r['description']}\n{r['false_positive_guard']}"
            if _INJECTION_RE.search(blob): inj_hits += 1
            if _SECRET_LEAK_RE.search(blob): sec_hits += 1
        for r in t_rows:
            blob = f"{r['name']}\n{r['summary']}\n{r['detection_rule']}"
            if _INJECTION_RE.search(blob): inj_hits += 1
            if _SECRET_LEAK_RE.search(blob): sec_hits += 1
        for r in s_rows:
            blob = f"{r['title']}\n{r['summary']}"
            if _INJECTION_RE.search(blob): inj_hits += 1
            if _SECRET_LEAK_RE.search(blob): sec_hits += 1

        md_files_ok = sum(1 for r in s_rows if Path(r["file_path"]).is_file())
    finally:
        con.close()

    stats = get_mobile_300_stats()
    passed = (
        qc == "ok"
        and stats["methodologies"] == {"total": 300, "android": 150, "ios": 150}
        and stats["ttps"] == {"total": 300, "android": 150, "ios": 150}
        and stats["skills"] == {"total": 300, "android": 150, "ios": 150}
        and md_files_ok == 300
        and len(bad_mitre) == 0
        and len(bad_specs) == 0
        and dup_m == 0
        and dup_t == 0
        and dup_s == 0
        and inj_hits == 0
        and sec_hits == 0
    )
    return {
        "ok": passed,
        "quick_check": qc,
        "stats": stats,
        "md_files_ok": md_files_ok,
        "bad_mitre_refs": bad_mitre[:5],
        "bad_specialist_refs": bad_specs[:5],
        "duplicates": {"methodologies": dup_m, "ttps": dup_t, "skills": dup_s},
        "injection_hits": inj_hits,
        "secret_leaks": sec_hits,
    }


if __name__ == "__main__":
    res = build_mobile_300_database(force=True)
    aud = audit_mobile_300_integrity()
    print(json.dumps({"build": res, "audit": aud}, indent=2))
