"""
Hybrid STRIX Phase 7.2 / v8.0 5-Hour Sprint — Security Knowledge Assurance, Schema Validation & Hybrid Grounded Retrieval.

Clean-room defensive adoption of:
  - CVE List V5 JSON 5.x record validation (timestamps, SemVer ordering, CVSS vectors, REJECTED state, ADP, CWE catalog)
  - OpenSSF OSV / Google OSV advisory schema & SemVer range-ordering validation (withdrawn, timestamps, CVSS, CWE)
  - MITRE CWE active vs deprecated taxonomy separation & consistency auditing
  - Cross-store & intra-store metadata contradiction detection (strictly read-only)
  - Pyserini Reciprocal Rank Fusion (RRF) + Precision@k / Recall@k / MRR / Citation Correctness with weakref GC hygiene

Strictly READ-ONLY against all 16 production SQLite KB stores; enhanced indexing & deduplication
experiments run exclusively on isolated SQLite copies (zero production DB schema mutations).
"""
from __future__ import annotations

import datetime
import hashlib
import json
import math
import re
import sqlite3
import threading
import time
import weakref
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

import jsonschema

STRIX_HOME = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent.parent)))

CURATED_16_KBS = [
    ("dual_kb_index", "external_knowledge/dual_kb_index.db", "kb_records", "production_mixed"),
    ("strix_kb", "knowledge-base/strix_kb.db", "docs", "production"),
    ("anthropic_and_burpai", "external_knowledge/anthropic_and_burpai_index.db", "ext_knowledge_records", "production"),
    ("awesome_offensive_skills", "external_knowledge/awesome_offensive_skills_index.db", "off_skill_records", "production_mixed"),
    ("ctf_100_skills", "external_knowledge/ctf_100_skills_kb.db", "ctf_skills_100", "educational_ctf"),
    ("strix_ctf_edu_kb", "external_knowledge/ctf_edu_library/strix_ctf_edu_kb.db", "ctf_edu_records", "educational_ctf"),
    ("curated_500_skills", "external_knowledge/curated_500_skills_index.db", "curated_500_records", "production_mixed"),
    ("extended_200_methods", "external_knowledge/extended_200_methods_ttps.db", "extended_methods", "production"),
    ("github_repos_200", "external_knowledge/github_repos_200.db", "github_repos_200", "production"),
    ("mobile_300_ecosystem", "external_knowledge/mobile_300_ecosystem.db", "mobile_skills", "production"),
    ("mobile_security_kb", "external_knowledge/mobile_security_kb.db", "mobile_records", "production"),
    ("semgrep_rules_index", "external_knowledge/semgrep_rules_index.db", "semgrep_rules", "production"),
    ("cve_cache", "knowledge/cve_cache.db", "cve_advisory_cache", "production"),
    ("bounty_memory", "bounty-memory/strix_bounty_memory.db", "vrt_entries", "production"),
    ("pentagi_guides", "pentagi_guides.db", "procedural_guides", "production"),
    ("shared_ctf_knowledge", "ctf_projects/_shared_ctf_knowledge.db", "ctf_lessons", "educational_ctf"),
]

# Token-boundary commercial-safe SPDX patterns (prevents substring bypasses like "Limited" or "Omitted")
_COMMERCIAL_SAFE_RE = re.compile(
    r"(?:"
    r"\bmit\b|"
    r"\bapache[- ]?2(?:\.0)?\b|"
    r"\bbsd(?:-[23]-clause)?\b|"
    r"\bisc\b|"
    r"\bcc0(?:-1\.0)?\b|"
    r"\bcc-by(?:-sa)?(?:-4\.0)?\b|"
    r"\bpublic[- ]domain\b|"
    r"\bmitre\b|"
    r"\bunlicense\b|"
    r"\b0bsd\b|"
    r"\bmpl-2\.0\b"
    r")",
    re.I,
)
_RESTRICTED_LICENSE_RE = re.compile(
    r"(?:"
    r"noassertion|unspecified|unknown|custom_review_required|proprietary|"
    r"\ba?l?gpl\b|gpl-|agpl|lgpl|"
    r"\bcc-by-nc\b|\bby-nc\b|noncommercial|"
    r"semgrep rules license|elastic-2|attribution reference only"
    r")",
    re.I,
)
_UNLICENSED_MARKER_RE = re.compile(
    r"(?:^$|noassertion|unspecified|unknown|custom_review_required|^none$|^local$|attribution only|attribution reference only|^custom$)",
    re.I,
)

CVE_V5_MINIMAL_SCHEMA = {
    "type": "object",
    "required": ["dataType", "dataVersion", "cveMetadata", "containers"],
    "properties": {
        "dataType": {"const": "CVE_RECORD"},
        "dataVersion": {"type": "string", "pattern": r"^5\.[0-9]+"},
        "cveMetadata": {
            "type": "object",
            "required": ["cveId", "state"],
            "properties": {
                "cveId": {"type": "string", "pattern": r"^CVE-\d{4}-\d{4,}$"},
                "state": {"enum": ["PUBLISHED", "REJECTED", "RESERVED"]},
            },
        },
        "containers": {
            "type": "object",
            "required": ["cna"],
            "properties": {
                "cna": {"type": "object"},
            },
        },
    },
}

OSV_MINIMAL_SCHEMA = {
    "type": "object",
    "required": ["id", "modified"],
    "properties": {
        "schema_version": {"type": "string"},
        "id": {"type": "string", "minLength": 5},
        "modified": {"type": "string", "pattern": r"^\d{4}-\d{2}-\d{2}T"},
        "aliases": {"type": "array", "items": {"type": "string"}},
        "affected": {
            "type": "array",
            "items": {
                "type": "object",
                "required": ["package"],
                "properties": {
                    "package": {
                        "type": "object",
                        "required": ["ecosystem", "name"],
                    },
                    "ranges": {"type": "array"},
                },
            },
        },
    },
}

CWE_RE = re.compile(r"\bCWE-(\d{1,5})\b", re.I)
CWE_EXACT_RE = re.compile(r"^CWE-(\d{1,5})$", re.I)
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.I)
OSV_ID_RE = re.compile(r"^(?:GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CVE-\d{4}-\d{4,}|PYSEC-\d{4}-\d+|RUSTSEC-\d{4}-\d+|GO-\d{4}-\d+|OSV-[A-Z0-9-]+|[A-Z]{2,12}-\d{4}-\d+)$", re.I)
CVSS_VECTOR_RE = re.compile(r"^(?:CVSS:(?:3\.[01]|4\.0)/[A-Z0-9:/._-]+|AV:[LAN]/AC:[HML]/Au:[MSN]/[A-Z:/-]+)$")

_MALFORMED_TITLE_RE = re.compile(
    r"(?:^$|^[-=_`~*?#]{2,}$|^<(?:(?:div|p|picture|a|img|h[1-6])\b|!--)|^!\[[^\]]*\]\(|<%|\{\{|\{%|^(?:todo|tbd)$)",
    re.I,
)
_UNDETECTED_CTF_RE = re.compile(
    r"(?:\bctf\b|capture[- ]the[- ]flag|bountypay|hacker101|hackyholidays|picoctf|hackthebox|tryhackme|rsactftool|rsa-ctf-tool|\bpwntools\b)",
    re.I,
)

_FTS_STOPWORDS = frozenset({
    "a", "an", "and", "are", "as", "at", "be", "by", "can", "do", "does", "for",
    "from", "how", "i", "if", "in", "into", "is", "it", "of", "on", "or", "should",
    "that", "the", "their", "this", "to", "what", "when", "where", "which", "who",
    "why", "with", "we", "you", "your",
})

# Official MITRE CWE Categories & Views frequently cited in security KBs (distinct from Weakness entries)
MITRE_CWE_CATEGORIES = {
    "CWE-2", "CWE-16", "CWE-19", "CWE-189", "CWE-254", "CWE-255", "CWE-264", "CWE-265",
    "CWE-310", "CWE-320", "CWE-388", "CWE-399", "CWE-714", "CWE-723", "CWE-729",
    "CWE-840", "CWE-919", "CWE-929", "CWE-930", "CWE-932", "CWE-934", "CWE-937",
    "CWE-1018", "CWE-1205",
}

_AUTHORITATIVE_SOURCE_MARKERS = (
    "mitre", "owasp", "nvd", "osv", "ghsa", "cisa_kev", "nist_sp800_53",
    "openssf", "slsa", "cyclonedx", "spdx", "first_epss", "intoto", "cwe", "capec", "atlas", "d3fend",
)


def normalize_cwe_id(raw_num: str) -> str:
    """Normalize zero-padded CWE strings like CWE-089 -> CWE-89 while preserving CWE-000 as invalid."""
    s = str(raw_num or "").strip().upper()
    if s.startswith("CWE-"):
        s = s[4:]
    if not s.isdigit():
        return ""
    n = int(s)
    return "CWE-000" if n == 0 else f"CWE-{n}"


def load_cwe_taxonomy_catalog(strix_home: Path = STRIX_HOME) -> tuple[set[str], set[str]]:
    """Load local read-only MITRE CWE catalog split into (active_cwes, deprecated_cwes)."""
    active: set[str] = set()
    deprecated: set[str] = set()
    kb = strix_home / "knowledge-base/strix_kb.db"
    if not kb.is_file():
        return active, deprecated
    con = sqlite3.connect(f"file:{kb}?mode=ro", uri=True, timeout=3.0)
    try:
        for ext_id, title in con.execute(
            "SELECT external_id, COALESCE(title, '') FROM docs WHERE external_id LIKE 'CWE-%'"
        ).fetchall():
            if not ext_id:
                continue
            cid = str(ext_id).strip().upper()
            if "DEPRECATED" in str(title).upper():
                deprecated.add(cid)
            else:
                active.add(cid)
    finally:
        con.close()
    return active, deprecated


def load_canonical_cwe_catalog(strix_home: Path = STRIX_HOME, *, include_deprecated: bool = False) -> set[str]:
    """Load official active MITRE CWE IDs from local read-only strix_kb.db (excludes 28 deprecated CWEs by default)."""
    active, deprecated = load_cwe_taxonomy_catalog(strix_home)
    return (active | deprecated) if include_deprecated else active


def is_license_commercial_safe(lic: str | None) -> bool:
    """Strict fail-closed SPDX word-boundary license classifier (CWE-636 immune to substring bypasses)."""
    s = str(lic or "").strip()
    if not s:
        return False
    if _RESTRICTED_LICENSE_RE.search(s):
        return False
    return bool(_COMMERCIAL_SAFE_RE.search(s))


def classify_license_tier(lic: str | None) -> str:
    """Return structured license tier: permissive | attribution_sharealike | terms_of_use | restricted_copyleft | noncommercial | unlicensed."""
    s = str(lic or "").strip()
    if not s or _UNLICENSED_MARKER_RE.search(s):
        return "unlicensed"
    low = s.lower()
    if re.search(r"\b(?:cc-by-nc|by-nc|noncommercial)\b", low):
        return "noncommercial"
    if re.search(r"(?:\ba?l?gpl\b|gpl-|agpl|lgpl|semgrep rules license|elastic-2|proprietary)", low):
        return "restricted_copyleft"
    if "mitre" in low and "terms" in low:
        return "terms_of_use"
    if re.search(r"\bcc-by-sa(?:-4\.0)?\b", low):
        return "attribution_sharealike"
    if _COMMERCIAL_SAFE_RE.search(s):
        return "permissive"
    return "unlicensed"


def _parse_iso_dt(val: Any) -> datetime.datetime | None:
    s = str(val or "").strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt
    except ValueError:
        return None


def _parse_semver_tuple(ver: str) -> tuple[int, int, int, str] | None:
    s = str(ver or "").strip().lstrip("vV")
    if s == "0":
        return (0, 0, 0, "")
    m = re.match(r"^(\d+)(?:\.(\d+))?(?:\.(\d+))?(?:-([A-Za-z0-9.-]+))?", s)
    if not m:
        return None
    return (int(m.group(1)), int(m.group(2) or 0), int(m.group(3) or 0), m.group(4) or "")


def _semver_gt(a: tuple[int, int, int, str], b: tuple[int, int, int, str]) -> bool:
    if a[:3] != b[:3]:
        return a[:3] > b[:3]
    # Release > pre-release (e.g., 1.0.0 > 1.0.0-alpha)
    if not a[3] and b[3]:
        return True
    if a[3] and not b[3]:
        return False
    return a[3] > b[3]


def _check_cvss_metric(score: Any, severity: Any, vector: Any, label: str, errors: list[str], warnings: list[str]) -> None:
    if vector is not None and str(vector).strip():
        if not CVSS_VECTOR_RE.match(str(vector).strip()):
            errors.append(f"{label}:invalid_cvss_vector")
    if score is not None:
        try:
            sc = float(score)
            if sc < 0.0 or sc > 10.0 or math.isnan(sc):
                errors.append(f"{label}:cvss_score_out_of_range:{score}")
            elif severity:
                sev_u = str(severity).strip().upper()
                expected = "NONE" if sc == 0.0 else ("LOW" if sc < 4.0 else ("MEDIUM" if sc < 7.0 else ("HIGH" if sc < 9.0 else "CRITICAL")))
                if sev_u in ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL") and sev_u != expected:
                    warnings.append(f"{label}:cvss_severity_mismatch:{sev_u}_vs_{expected}")
        except (TypeError, ValueError):
            errors.append(f"{label}:invalid_cvss_score")


def validate_cve_v5_record(
    record: dict[str, Any],
    valid_cwes: set[str] | None = None,
    *,
    deprecated_cwes: set[str] | None = None,
    max_age_days: int | None = None,
) -> dict[str, Any]:
    """Validate a CVE JSON 5.x record against CVE List V5 structural, timestamp, SemVer, CVSS, and CWE rules."""
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(record, dict):
        return {"valid": False, "cve_id": None, "state": None, "cwes": [], "errors": ["record_not_object"], "warnings": []}

    try:
        jsonschema.validate(instance=record, schema=CVE_V5_MINIMAL_SCHEMA)
    except jsonschema.ValidationError as ex:
        errors.append(f"schema:{ex.message}")

    meta = record.get("cveMetadata") if isinstance(record.get("cveMetadata"), dict) else {}
    state = str(meta.get("state") or "")
    containers = record.get("containers") if isinstance(record.get("containers"), dict) else {}
    cna = containers.get("cna") if isinstance(containers.get("cna"), dict) else {}

    # Timestamp ordering & staleness
    dt_pub = _parse_iso_dt(meta.get("datePublished")) if meta.get("datePublished") else None
    dt_upd = _parse_iso_dt(meta.get("dateUpdated")) if meta.get("dateUpdated") else None
    if meta.get("datePublished") and dt_pub is None:
        errors.append("invalid_datePublished")
    if meta.get("dateUpdated") and dt_upd is None:
        errors.append("invalid_dateUpdated")
    if dt_pub and dt_upd and dt_upd < dt_pub:
        errors.append("dateUpdated_precedes_datePublished")
    if max_age_days is not None and (dt_upd or dt_pub):
        age_d = (datetime.datetime.now(datetime.timezone.utc) - (dt_upd or dt_pub)).days
        if age_d > max_age_days:
            warnings.append(f"stale_advisory_age_days:{age_d}")

    # State-aware description vs rejectedReasons requirement (CVE 5.1 spec compliant)
    if state == "REJECTED":
        rej = cna.get("rejectedReasons") or []
        if not rej or not any(isinstance(r, dict) and str(r.get("value", "")).strip() for r in rej):
            errors.append("rejected_cve_missing_rejectedReasons")
    else:
        descs = cna.get("descriptions") or []
        if not descs or not any(isinstance(d, dict) and str(d.get("value", "")).strip() for d in descs):
            errors.append("missing_nonempty_description")

    # Affected version range ordering
    for idx, aff in enumerate(cna.get("affected") or []):
        if not isinstance(aff, dict):
            continue
        for v_idx, vrec in enumerate(aff.get("versions") or []):
            if not isinstance(vrec, dict):
                continue
            v_start = _parse_semver_tuple(vrec.get("version", ""))
            v_lt = _parse_semver_tuple(vrec.get("lessThan", "")) if vrec.get("lessThan") else None
            v_lte = _parse_semver_tuple(vrec.get("lessThanOrEqual", "")) if vrec.get("lessThanOrEqual") else None
            if v_start and v_lt and not _semver_gt(v_lt, v_start):
                errors.append(f"affected[{idx}].versions[{v_idx}]:inverted_range_{vrec.get('version')}_ge_{vrec.get('lessThan')}")
            if v_start and v_lte and _semver_gt(v_start, v_lte):
                errors.append(f"affected[{idx}].versions[{v_idx}]:inverted_range_{vrec.get('version')}_gt_{vrec.get('lessThanOrEqual')}")

    # CVSS metrics validation across cna + adp
    adp_list = containers.get("adp") if isinstance(containers.get("adp"), list) else []
    for box_name, box in [("cna", cna)] + [(f"adp[{i}]", a) for i, a in enumerate(adp_list) if isinstance(a, dict)]:
        for m_idx, met in enumerate(box.get("metrics") or []):
            if not isinstance(met, dict):
                continue
            for ck in ("cvssV4_0", "cvssV3_1", "cvssV3_0", "cvssV2_0"):
                cobj = met.get(ck)
                if isinstance(cobj, dict):
                    _check_cvss_metric(cobj.get("baseScore"), cobj.get("baseSeverity"), cobj.get("vectorString"), f"{box_name}.{ck}[{m_idx}]", errors, warnings)

    # CWE extraction across cna + adp with normalization & deprecated-CWE checks
    cwes_found: list[str] = []
    for box in [cna] + [a for a in adp_list if isinstance(a, dict)]:
        for pt in box.get("problemTypes") or []:
            if not isinstance(pt, dict):
                continue
            for d in (pt.get("descriptions") or []):
                if not isinstance(d, dict):
                    continue
                raw_cid = str(d.get("cweId") or "").strip().upper()
                if not raw_cid:
                    continue
                m_ex = CWE_EXACT_RE.match(raw_cid)
                if not m_ex:
                    errors.append(f"malformed_cwe_id:{raw_cid}")
                    continue
                cid = normalize_cwe_id(m_ex.group(1))
                if cid == "CWE-000":
                    errors.append("invalid_cwe_id:CWE-000")
                    continue
                cwes_found.append(cid)
                if deprecated_cwes and cid in deprecated_cwes:
                    warnings.append(f"deprecated_cwe:{cid}")
                elif valid_cwes and cid not in valid_cwes:
                    warnings.append(f"unrecognized_cwe:{cid}")
    if state != "REJECTED" and not cwes_found:
        warnings.append("missing_cwe_classification")

    refs = cna.get("references") or []
    if state != "REJECTED" and not refs:
        warnings.append("missing_source_references")
    for r_idx, ref in enumerate(refs):
        if isinstance(ref, dict) and not str(ref.get("url") or "").strip().startswith(("http://", "https://")):
            warnings.append(f"invalid_reference_url[{r_idx}]")

    return {
        "valid": len(errors) == 0,
        "cve_id": meta.get("cveId"),
        "state": state,
        "cwes": sorted(set(cwes_found)),
        "errors": errors,
        "warnings": warnings,
    }


def validate_osv_advisory(
    advisory: dict[str, Any],
    *,
    valid_cwes: set[str] | None = None,
    deprecated_cwes: set[str] | None = None,
    max_age_days: int | None = None,
) -> dict[str, Any]:
    """Validate an OpenSSF OSV / GHSA advisory for schema, SemVer ordering, timestamps, withdrawn status, CVSS & CWE."""
    errors: list[str] = []
    warnings: list[str] = []
    if not isinstance(advisory, dict):
        return {"valid": False, "advisory_id": None, "aliases": [], "cwes": [], "is_withdrawn": False, "errors": ["advisory_not_object"], "warnings": []}

    try:
        jsonschema.validate(instance=advisory, schema=OSV_MINIMAL_SCHEMA)
    except jsonschema.ValidationError as ex:
        errors.append(f"schema:{ex.message}")

    adv_id = str(advisory.get("id") or "").strip()
    if adv_id and not OSV_ID_RE.match(adv_id):
        errors.append(f"invalid_osv_id_format:{adv_id[:40]}")

    dt_mod = _parse_iso_dt(advisory.get("modified"))
    dt_pub = _parse_iso_dt(advisory.get("published")) if advisory.get("published") else None
    if dt_mod is None:
        errors.append("invalid_modified_timestamp")
    if advisory.get("published") and dt_pub is None:
        errors.append("invalid_published_timestamp")
    if dt_mod and dt_pub and dt_mod < dt_pub:
        errors.append("modified_precedes_published")
    if max_age_days is not None and dt_mod:
        age_d = (datetime.datetime.now(datetime.timezone.utc) - dt_mod).days
        if age_d > max_age_days:
            warnings.append(f"stale_advisory_age_days:{age_d}")

    is_withdrawn = bool(advisory.get("withdrawn"))
    if is_withdrawn:
        if _parse_iso_dt(advisory.get("withdrawn")) is None:
            errors.append("invalid_withdrawn_timestamp")
        warnings.append("advisory_withdrawn")

    # CVSS severity vector validation
    for s_idx, sev in enumerate(advisory.get("severity") or []):
        if isinstance(sev, dict) and str(sev.get("type") or "").startswith("CVSS"):
            _check_cvss_metric(None, None, sev.get("score"), f"severity[{s_idx}]", errors, warnings)

    affected = advisory.get("affected") or []
    if not affected:
        warnings.append("missing_affected_packages")
    else:
        for idx, aff in enumerate(affected):
            if not isinstance(aff, dict):
                errors.append(f"affected[{idx}]:not_object")
                continue
            ranges = aff.get("ranges") or []
            versions = aff.get("versions") or []
            if not ranges and not versions:
                errors.append(f"affected[{idx}]:missing_ranges_and_versions")
            for r_idx, r in enumerate(ranges):
                if not isinstance(r, dict):
                    errors.append(f"affected[{idx}].ranges[{r_idx}]:not_object")
                    continue
                rtype = str(r.get("type") or "").upper()
                if rtype and rtype not in ("SEMVER", "ECOSYSTEM", "GIT"):
                    errors.append(f"affected[{idx}].ranges[{r_idx}]:invalid_range_type:{rtype}")
                if rtype == "GIT" and not r.get("repo"):
                    errors.append(f"affected[{idx}].ranges[{r_idx}]:git_range_missing_repo")
                events = r.get("events") or []
                if not events or not any(isinstance(ev, dict) and "introduced" in ev for ev in events):
                    errors.append(f"affected[{idx}]:range_missing_introduced_event")
                elif rtype in ("SEMVER", "ECOSYSTEM", ""):
                    cur_intro: tuple[int, int, int, str] | None = None
                    cur_intro_raw = ""
                    for ev in events:
                        if not isinstance(ev, dict):
                            continue
                        if "introduced" in ev:
                            cur_intro_raw = str(ev["introduced"])
                            cur_intro = _parse_semver_tuple(cur_intro_raw)
                        elif "fixed" in ev and cur_intro is not None:
                            fx = _parse_semver_tuple(str(ev["fixed"]))
                            if fx is not None and not _semver_gt(fx, cur_intro):
                                errors.append(f"affected[{idx}].ranges[{r_idx}]:inverted_semver_{cur_intro_raw}_ge_{ev['fixed']}")
                        elif "last_affected" in ev and cur_intro is not None:
                            la = _parse_semver_tuple(str(ev["last_affected"]))
                            if la is not None and _semver_gt(cur_intro, la):
                                errors.append(f"affected[{idx}].ranges[{r_idx}]:inverted_semver_{cur_intro_raw}_gt_{ev['last_affected']}")

    db_spec = advisory.get("database_specific") if isinstance(advisory.get("database_specific"), dict) else {}
    cwes: list[str] = []
    for raw_c in (db_spec.get("cwe_ids") or []):
        sc = str(raw_c or "").strip().upper()
        m_ex = CWE_EXACT_RE.match(sc)
        if not m_ex:
            errors.append(f"malformed_cwe_id:{sc[:32]}")
            continue
        cid = normalize_cwe_id(m_ex.group(1))
        if cid == "CWE-000":
            errors.append("invalid_cwe_id:CWE-000")
            continue
        cwes.append(cid)
        if deprecated_cwes and cid in deprecated_cwes:
            warnings.append(f"deprecated_cwe:{cid}")
        elif valid_cwes and cid not in valid_cwes:
            warnings.append(f"unrecognized_cwe:{cid}")
    if not cwes:
        warnings.append("missing_cwe_ids")

    return {
        "valid": len(errors) == 0,
        "advisory_id": adv_id or None,
        "aliases": advisory.get("aliases") or [],
        "cwes": sorted(set(cwes)),
        "is_withdrawn": is_withdrawn,
        "errors": errors,
        "warnings": warnings,
    }


def detect_metadata_contradictions_ro(strix_home: Path = STRIX_HOME) -> dict[str, Any]:
    """
    Strictly read-only cross-store & intra-store metadata contradiction detector across curated STRIX KBs.
    Surfaces repo-license conflicts, CVE-to-CWE conflicts, Bugcrowd VRT conflicts, and duplicate-title divergence.
    """
    repo_license_conflicts: list[dict[str, Any]] = []
    cve_cwe_conflicts: list[dict[str, Any]] = []
    vrt_conflicts: list[dict[str, Any]] = []
    intra_dual_kb_title_conflicts = {"domain": 0, "cwe": 0, "safety": 0, "license": 0}
    cve_cache_hygiene = {"withdrawn_advisories": [], "smoke_test_rows": [], "osv_missing_cvss_vector": 0, "osv_missing_references": 0, "osv_total": 0}

    p_dkb = strix_home / "external_knowledge/dual_kb_index.db"
    p_gh = strix_home / "external_knowledge/github_repos_200.db"
    p_cve = strix_home / "knowledge/cve_cache.db"
    p_mob = strix_home / "external_knowledge/mobile_security_kb.db"
    p_skb = strix_home / "knowledge-base/strix_kb.db"
    p_bm = strix_home / "bounty-memory/strix_bounty_memory.db"

    # 1. Cross-store repository license contradictions (dual_kb_index vs github_repos_200)
    dkb_repo_lics: dict[str, set[str]] = defaultdict(set)
    gh_repo_lics: dict[str, str] = {}
    if p_dkb.is_file():
        con = sqlite3.connect(f"file:{p_dkb}?mode=ro", uri=True, timeout=3.0)
        try:
            for url, lic in con.execute("SELECT DISTINCT COALESCE(source_url,''), COALESCE(source_license,'') FROM kb_records WHERE source_url LIKE '%github.com/%'").fetchall():
                m = re.search(r"github\.com/([^/]+/[^/#?]+)", str(url), re.I)
                if m:
                    slug = m.group(1).rstrip(".git").lower()
                    dkb_repo_lics[slug].add(str(lic).strip())
            # Intra-store duplicate-title divergence
            for _t, d_cnt, c_cnt, s_cnt, l_cnt in con.execute(
                """SELECT LOWER(TRIM(normalized_title)),
                          COUNT(DISTINCT COALESCE(security_domain,'')),
                          COUNT(DISTINCT COALESCE(cwe_text,'')),
                          COUNT(DISTINCT COALESCE(safety_classification,'')),
                          COUNT(DISTINCT COALESCE(source_license,''))
                   FROM kb_records
                   WHERE TRIM(COALESCE(normalized_title,'')) != ''
                   GROUP BY LOWER(TRIM(normalized_title))
                   HAVING COUNT(*) > 1"""
            ).fetchall():
                if d_cnt > 1: intra_dual_kb_title_conflicts["domain"] += 1
                if c_cnt > 1: intra_dual_kb_title_conflicts["cwe"] += 1
                if s_cnt > 1: intra_dual_kb_title_conflicts["safety"] += 1
                if l_cnt > 1: intra_dual_kb_title_conflicts["license"] += 1
        except sqlite3.Error:
            pass
        finally:
            con.close()

    if p_gh.is_file():
        con = sqlite3.connect(f"file:{p_gh}?mode=ro", uri=True, timeout=3.0)
        try:
            cols = {r[1] for r in con.execute("PRAGMA table_info(github_repos_200)").fetchall()}
            slug_col = "full_name" if "full_name" in cols else ("repo_slug" if "repo_slug" in cols else "url")
            lic_col = "license" if "license" in cols else "source_license"
            if slug_col in cols and lic_col in cols:
                for raw_s, lic in con.execute(f"SELECT COALESCE({slug_col},''), COALESCE({lic_col},'') FROM github_repos_200").fetchall():
                    m = re.search(r"(?:github\.com/)?([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)", str(raw_s))
                    if m:
                        gh_repo_lics[m.group(1).lower()] = str(lic).strip()
        except sqlite3.Error:
            pass
        finally:
            con.close()

    for slug, d_lics in sorted(dkb_repo_lics.items()):
        g_lic = gh_repo_lics.get(slug)
        if g_lic is not None:
            norm_d = {x.upper() for x in d_lics if x}
            if len(norm_d) > 1 or (norm_d and g_lic.upper() not in norm_d):
                repo_license_conflicts.append({
                    "repo": slug, "dual_kb_licenses": sorted(d_lics), "github_repos_200_license": g_lic,
                })

    # 2. Cross-store CVE CWE conflicts + cve_cache.db advisory hygiene
    cve_cwe_by_store: dict[str, dict[str, set[str]]] = defaultdict(lambda: defaultdict(set))
    if p_cve.is_file():
        con = sqlite3.connect(f"file:{p_cve}?mode=ro", uri=True, timeout=3.0)
        try:
            tables = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "osv_advisories" in tables:
                osv_rows = con.execute("SELECT ghsa_id, COALESCE(cve_id,''), COALESCE(cwe_ids_json,''), COALESCE(cvss_vector,''), COALESCE(references_json,'') FROM osv_advisories").fetchall()
                cve_cache_hygiene["osv_total"] = len(osv_rows)
                for gid, cid, cwes_j, vec, refs_j in osv_rows:
                    if not str(vec).strip():
                        cve_cache_hygiene["osv_missing_cvss_vector"] += 1
                    if str(refs_j).strip() in ("", "[]", "null"):
                        cve_cache_hygiene["osv_missing_references"] += 1
                    if cid:
                        for m in CWE_RE.findall(str(cwes_j)):
                            cve_cwe_by_store[cid.upper()]["cve_cache.osv"].add(normalize_cwe_id(m))
            if "cve_advisory_cache" in tables:
                for ck, payload in con.execute("SELECT COALESCE(cache_key,''), COALESCE(payload_json,'') FROM cve_advisory_cache").fetchall():
                    if re.search(r":(?:123|test|dummy|okhttp 4\.9\.0 cve):", str(ck), re.I):
                        cve_cache_hygiene["smoke_test_rows"].append(str(ck))
                    if "withdrawn" in str(payload).lower():
                        cves_in_p = sorted(set(CVE_RE.findall(str(payload))))
                        cve_cache_hygiene["withdrawn_advisories"].append({"cache_key": str(ck), "cves": cves_in_p[:5]})
                    try:
                        obj = json.loads(payload)
                        items = obj if isinstance(obj, list) else (obj.get("advisories") or obj.get("items") or obj.get("cves") or []) if isinstance(obj, dict) else []
                        for it in items:
                            if not isinstance(it, dict):
                                continue
                            cid = str(it.get("cve_id") or it.get("id") or "").upper()
                            if cid.startswith("CVE-"):
                                raw_c = json.dumps(it.get("cwes") or it.get("cwe_ids") or it.get("cwe") or "")
                                for m in CWE_RE.findall(raw_c):
                                    cve_cwe_by_store[cid]["cve_cache.advisory"].add(normalize_cwe_id(m))
                    except Exception:
                        pass
        except sqlite3.Error:
            pass
        finally:
            con.close()

    if p_dkb.is_file() and cve_cwe_by_store:
        con = sqlite3.connect(f"file:{p_dkb}?mode=ro", uri=True, timeout=3.0)
        try:
            for src_id, title, cwe_t, summ in con.execute(
                "SELECT COALESCE(source_id,''), COALESCE(normalized_title,''), COALESCE(cwe_text,''), COALESCE(summary_text,'') FROM kb_records WHERE normalized_title LIKE '%CVE-%' OR summary_text LIKE '%CVE-%'"
            ).fetchall():
                cves = {m.upper() for m in CVE_RE.findall(f"{title} {summ}")}
                hit_cves = cves & set(cve_cwe_by_store.keys())
                if not hit_cves:
                    continue
                cwes = {normalize_cwe_id(m) for m in CWE_RE.findall(str(cwe_t))}
                if cwes:
                    for cid in hit_cves:
                        cve_cwe_by_store[cid][f"dual_kb.{src_id}"].update(cwes)
        except sqlite3.Error:
            pass
        finally:
            con.close()

    if p_mob.is_file() and cve_cwe_by_store:
        con = sqlite3.connect(f"file:{p_mob}?mode=ro", uri=True, timeout=3.0)
        try:
            cols = {r[1] for r in con.execute("PRAGMA table_info(mobile_records)").fetchall()}
            if "cwe_ids_json" in cols or "cwe_ids" in cols:
                ccol = "cwe_ids_json" if "cwe_ids_json" in cols else "cwe_ids"
                for title, cval in con.execute(f"SELECT COALESCE(title,''), COALESCE({ccol},'') FROM mobile_records WHERE title LIKE '%CVE-%'").fetchall():
                    for cid in ({m.upper() for m in CVE_RE.findall(str(title))} & set(cve_cwe_by_store.keys())):
                        for m in CWE_RE.findall(str(cval)):
                            cve_cwe_by_store[cid]["mobile_security_kb"].add(normalize_cwe_id(m))
        except sqlite3.Error:
            pass
        finally:
            con.close()

    for cid, by_src in sorted(cve_cwe_by_store.items()):
        non_empty = {s: sorted(v) for s, v in by_src.items() if v}
        if len(non_empty) >= 2 and len({tuple(v) for v in non_empty.values()}) > 1:
            cve_cwe_conflicts.append({"cve_id": cid, "cwe_sets_by_store": non_empty})

    # 3. Bugcrowd VRT conflicts (strix_kb vs bounty_memory)
    if p_skb.is_file() and p_bm.is_file():
        skb_vrt: dict[str, tuple[str, set[str]]] = {}
        bm_vrt: dict[str, tuple[str, set[str]]] = {}
        con1 = sqlite3.connect(f"file:{p_skb}?mode=ro", uri=True, timeout=3.0)
        try:
            for ext_id, body in con1.execute("SELECT COALESCE(external_id,''), COALESCE(body,'') FROM docs WHERE LOWER(COALESCE(source_repo,'')) LIKE '%bugcrowd%' AND external_id != ''").fetchall():
                pm = re.search(r"Priority:\s*(P[1-5]|Varies)", str(body), re.I)
                prio = pm.group(1) if pm else ""
                cwes = {normalize_cwe_id(m) for m in CWE_RE.findall(str(body))}
                skb_vrt[str(ext_id).strip().lower()] = (prio, cwes)
        except sqlite3.Error:
            pass
        finally:
            con1.close()
        con2 = sqlite3.connect(f"file:{p_bm}?mode=ro", uri=True, timeout=3.0)
        try:
            cols = {r[1] for r in con2.execute("PRAGMA table_info(vrt_entries)").fetchall()}
            pcol = "priority" if "priority" in cols else ("severity" if "severity" in cols else "")
            ccol = "cwe_ids" if "cwe_ids" in cols else ("cwe" if "cwe" in cols else "")
            if "vrt_id" in cols and pcol:
                ccol_sql = ccol if ccol else "''"
            for vid, prio, cval in con2.execute(f"SELECT COALESCE(vrt_id,''), COALESCE({pcol},''), COALESCE({ccol_sql},'') FROM vrt_entries").fetchall():
                    bm_vrt[str(vid).strip().lower()] = (str(prio).strip(), {normalize_cwe_id(m) for m in CWE_RE.findall(str(cval))})
        except sqlite3.Error:
            pass
        finally:
            con2.close()
        for vid in sorted(set(skb_vrt.keys()) & set(bm_vrt.keys())):
            sp, sc = skb_vrt[vid]
            bp, bc = bm_vrt[vid]
            if (sp and bp and sp.lower() != bp.lower()) or (sc and bc and sc != bc):
                vrt_conflicts.append({"vrt_id": vid, "strix_kb": {"priority": sp, "cwes": sorted(sc)}, "bounty_memory": {"priority": bp, "cwes": sorted(bc)}})

    return {
        "repo_license_conflicts_count": len(repo_license_conflicts),
        "repo_license_conflicts_sample": repo_license_conflicts[:25],
        "cve_cwe_conflicts_count": len(cve_cwe_conflicts),
        "cve_cwe_conflicts_sample": cve_cwe_conflicts[:20],
        "vrt_conflicts_count": len(vrt_conflicts),
        "vrt_conflicts_sample": vrt_conflicts[:20],
        "intra_dual_kb_duplicate_title_conflicts": intra_dual_kb_title_conflicts,
        "cve_cache_advisory_hygiene": cve_cache_hygiene,
    }


def audit_all_16_knowledge_bases_ro(strix_home: Path = STRIX_HOME) -> dict[str, Any]:
    """
    Strictly read-only comprehensive quality audit across ALL 16 curated STRIX knowledge bases.
    Fixes NOASSERTION prefix inflation, detects deprecated CWEs, catches undetected CTF writeups,
    computes cross-store contradictions & cve_cache advisory hygiene, and uses timeout=3.0 everywhere.
    """
    active_cwes, deprecated_cwes = load_cwe_taxonomy_catalog(strix_home)
    per_db: list[dict[str, Any]] = []
    tot_rows = 0
    tot_licensed = 0
    tot_explicit_spdx = 0
    tot_commercial_safe = 0
    tot_hash_dups = 0
    tot_title_dups = 0
    tot_malformed_titles = 0
    tot_with_cwe = 0
    tot_invalid_cwe_refs = 0
    tot_deprecated_cwe_refs = 0
    tot_category_cwe_refs = 0
    tot_zero_pad_cwe_refs = 0
    tot_with_cve = 0
    tot_ctf_leak_in_prod = 0
    tot_ctf_undetected_in_prod = 0
    tot_contradiction_edges = 0
    tot_unresolved_refs_net = 0
    stores_missing_source = 0
    stores_missing_license = 0

    for name, rel_path, table, expected_scope in CURATED_16_KBS:
        p = strix_home / rel_path
        entry: dict[str, Any] = {
            "name": name, "path": rel_path, "primary_table": table,
            "expected_scope": expected_scope, "exists": p.is_file(),
            "quick_check_ok": False, "rows": 0,
        }
        if not p.is_file():
            per_db.append(entry)
            continue
        con = sqlite3.connect(f"file:{p}?mode=ro", uri=True, timeout=3.0)
        try:
            qc = con.execute("PRAGMA quick_check").fetchone()
            entry["quick_check_ok"] = bool(qc and qc[0] == "ok")
            cols = [r[1] for r in con.execute(f'PRAGMA table_info("{table}")').fetchall()]
            rows_cnt = con.execute(f'SELECT COUNT(*) FROM "{table}"').fetchone()[0]
            entry["rows"] = rows_cnt
            entry["size_kib"] = round(p.stat().st_size / 1024.0, 1)
            tot_rows += rows_cnt

            # Attribution & license audit (FIXED: excludes 'NOASSERTION (...)' & 'CUSTOM_REVIEW_REQUIRED'!)
            lic_col = next((c for c in ("source_license", "license") if c in cols), None)
            src_col = next((c for c in ("source_id", "source_repo", "source_repository", "source", "repo_id", "source_ref", "standard_ref") if c in cols), None)
            entry["has_license_column"] = lic_col is not None
            entry["has_source_column"] = src_col is not None
            if not lic_col:
                stores_missing_license += 1
            if not src_col:
                stores_missing_source += 1

            if lic_col:
                lic_rows = con.execute(f'SELECT COALESCE("{lic_col}", \'\'), COUNT(*) FROM "{table}" GROUP BY COALESCE("{lic_col}", \'\')').fetchall()
                non_empty = sum(cnt for v, cnt in lic_rows if v and not _UNLICENSED_MARKER_RE.search(str(v).strip()))
                spdx_cnt = sum(cnt for v, cnt in lic_rows if classify_license_tier(v) in ("permissive", "attribution_sharealike", "restricted_copyleft", "noncommercial"))
                comm_safe = sum(cnt for v, cnt in lic_rows if is_license_commercial_safe(v))
                entry["licensed_non_noassertion_rows"] = non_empty
                entry["explicit_spdx_rows"] = spdx_cnt
                entry["commercial_safe_rows"] = comm_safe
                tot_licensed += non_empty
                tot_explicit_spdx += spdx_cnt
                tot_commercial_safe += comm_safe
            else:
                entry["licensed_non_noassertion_rows"] = 0
                entry["explicit_spdx_rows"] = 0
                entry["commercial_safe_rows"] = 0

            # Hash & title duplicates + regex malformed title audit
            hash_col = next((c for c in ("content_hash", "content_sha256") if c in cols), None)
            title_col = next((c for c in ("normalized_title", "title", "name", "concept_name", "rule_id") if c in cols), None)
            if hash_col:
                hd = con.execute(
                    f'SELECT COALESCE(SUM(c - 1), 0) FROM (SELECT COUNT(*) AS c FROM "{table}" WHERE "{hash_col}" IS NOT NULL AND "{hash_col}" != \'\' GROUP BY "{hash_col}" HAVING c > 1)'
                ).fetchone()[0]
                entry["content_hash_duplicates"] = int(hd)
                tot_hash_dups += int(hd)
            else:
                # Fallback read-only content duplicate check on text column if store is reasonably small
                text_fb = next((c for c in ("summary", "message", "body", "reusable_lesson", "description") if c in cols), None)
                if text_fb and rows_cnt <= 5000:
                    seen_fb: set[str] = set()
                    fb_dups = 0
                    for (tv,) in con.execute(f'SELECT COALESCE("{text_fb}", \'\') FROM "{table}"').fetchall():
                        norm_t = re.sub(r"\s+", " ", str(tv).strip().lower())
                        if not norm_t:
                            continue
                        h = hashlib.sha256(norm_t.encode("utf-8")).hexdigest()[:20]
                        if h in seen_fb:
                            fb_dups += 1
                        else:
                            seen_fb.add(h)
                    entry["content_hash_duplicates"] = fb_dups
                    tot_hash_dups += fb_dups
                else:
                    entry["content_hash_duplicates"] = None

            if title_col:
                td = con.execute(
                    f'SELECT COALESCE(SUM(c - 1), 0) FROM (SELECT COUNT(*) AS c FROM "{table}" WHERE "{title_col}" IS NOT NULL AND "{title_col}" != \'\' GROUP BY LOWER(TRIM("{title_col}")) HAVING c > 1)'
                ).fetchone()[0]
                entry["title_duplicates"] = int(td)
                tot_title_dups += int(td)
                broken_titles = sum(
                    1 for (tv,) in con.execute(f'SELECT COALESCE("{title_col}", \'\') FROM "{table}"').fetchall()
                    if _MALFORMED_TITLE_RE.search(str(tv).strip())
                )
                entry["malformed_titles"] = int(broken_titles)
                tot_malformed_titles += int(broken_titles)
            else:
                entry["title_duplicates"] = None
                entry["malformed_titles"] = 0

            # CWE & CVE consistency scan (active vs deprecated vs category vs unrecognized)
            cwe_col = next((c for c in ("cwe_text", "cwe_ids_json", "cwe_ids", "cwe_references", "cwe", "external_id") if c in cols), None)
            cve_col = next((c for c in ("cve_ids_json", "cve_id") if c in cols), None)
            cwe_rows_hit = 0
            bad_cwe_cnt = 0
            dep_cwe_cnt = 0
            cat_cwe_cnt = 0
            zero_pad_cwe_cnt = 0
            distinct_cwes: set[str] = set()
            if cwe_col:
                for (val,) in con.execute(f'SELECT COALESCE("{cwe_col}", \'\') FROM "{table}"').fetchall():
                    raw_matches = CWE_RE.findall(str(val))
                    if raw_matches:
                        cwe_rows_hit += 1
                        for m in raw_matches:
                            if m.startswith("0") and m != "000":
                                zero_pad_cwe_cnt += 1
                            cid = normalize_cwe_id(m)
                            distinct_cwes.add(cid)
                            if deprecated_cwes and cid in deprecated_cwes:
                                dep_cwe_cnt += 1
                            elif active_cwes and cid not in active_cwes:
                                if cid in MITRE_CWE_CATEGORIES:
                                    cat_cwe_cnt += 1
                                else:
                                    bad_cwe_cnt += 1
            entry["rows_with_cwe"] = cwe_rows_hit
            entry["distinct_cwes"] = len(distinct_cwes)
            entry["deprecated_cwe_mentions"] = dep_cwe_cnt
            entry["mitre_category_cwe_mentions"] = cat_cwe_cnt
            entry["zero_padded_cwe_mentions"] = zero_pad_cwe_cnt
            entry["unrecognized_cwe_mentions"] = bad_cwe_cnt
            tot_with_cwe += cwe_rows_hit
            tot_invalid_cwe_refs += bad_cwe_cnt
            tot_deprecated_cwe_refs += dep_cwe_cnt
            tot_category_cwe_refs += cat_cwe_cnt
            tot_zero_pad_cwe_refs += zero_pad_cwe_cnt

            cve_rows_hit = 0
            if cve_col:
                for (val,) in con.execute(f'SELECT COALESCE("{cve_col}", \'\') FROM "{table}"').fetchall():
                    if CVE_RE.search(str(val)):
                        cve_rows_hit += 1
            entry["rows_with_cve_explicit_col"] = cve_rows_hit
            tot_with_cve += cve_rows_hit

            # Production vs CTF leakage check (both labeled AND suspected undetected CTF writeups!)
            ctf_leak = 0
            ctf_undetected = 0
            if expected_scope.startswith("production"):
                if "security_domain" in cols:
                    ctf_leak += con.execute(f'SELECT COUNT(*) FROM "{table}" WHERE LOWER(COALESCE(security_domain,\'\')) = \'ctf\'').fetchone()[0]
                    if title_col:
                        src_file_col = "source_file" if "source_file" in cols else ("source_path" if "source_path" in cols else title_col)
                        for tv, sfv in con.execute(
                            f'SELECT COALESCE("{title_col}",\'\'), COALESCE("{src_file_col}",\'\') FROM "{table}" WHERE LOWER(COALESCE(security_domain,\'\')) != \'ctf\''
                        ).fetchall():
                            comb = f"{tv} {sfv}"
                            if _UNDETECTED_CTF_RE.search(comb) and "kaitai" not in comb.lower():
                                ctf_undetected += 1
                if "report_category" in cols:
                    ctf_leak += con.execute(f'SELECT COUNT(*) FROM "{table}" WHERE LOWER(COALESCE(report_category,\'\')) LIKE \'%ctf%\'').fetchone()[0]
            entry["ctf_rows_in_production_store"] = int(ctf_leak)
            entry["ctf_suspected_undetected_rows"] = int(ctf_undetected)
            tot_ctf_leak_in_prod += int(ctf_leak)
            tot_ctf_undetected_in_prod += int(ctf_undetected)

            # Dual KB contradictions, unresolved refs & corrupt timestamps
            if name == "dual_kb_index":
                rel_cols = {r[1] for r in con.execute("PRAGMA table_info(kb_relationships)").fetchall()}
                ce = con.execute("SELECT COUNT(*) FROM kb_relationships WHERE conflict_flagged = 1").fetchone()[0] if "conflict_flagged" in rel_cols else 0
                entry["contradiction_edges"] = int(ce)
                tot_contradiction_edges += int(ce)
                entry["total_kg_relationships"] = con.execute("SELECT COUNT(*) FROM kb_relationships").fetchone()[0]
                entry["unresolved_refs_raw"] = con.execute("SELECT COUNT(*) FROM unresolved_refs").fetchone()[0]
                entry["unresolved_refs_distinct"] = con.execute("SELECT COUNT(*) FROM (SELECT DISTINCT source_kid, raw_ref FROM unresolved_refs)").fetchone()[0]
                entry["unresolved_refs_reconciled"] = con.execute("SELECT COUNT(*) FROM reconciled_unresolved_refs_audit").fetchone()[0]
                entry["unresolved_refs_net"] = entry["unresolved_refs_raw"] - entry["unresolved_refs_reconciled"]
                tot_unresolved_refs_net += int(entry["unresolved_refs_net"])
                if "last_updated" in cols:
                    entry["empty_last_updated_rows"] = con.execute("SELECT COUNT(*) FROM kb_records WHERE TRIM(COALESCE(last_updated,'')) = ''").fetchone()[0]
                    entry["corrupt_template_timestamp_rows"] = con.execute("SELECT COUNT(*) FROM kb_records WHERE last_updated LIKE '%<%'").fetchone()[0]
        except sqlite3.Error as ex:
            entry["error"] = str(ex)
        finally:
            con.close()
        per_db.append(entry)

    contradictions = detect_metadata_contradictions_ro(strix_home)

    return {
        "schema_version": "8.0-5h-kb-audit-16-stores-ro",
        "production_dbs_mutated": 0,
        "canonical_mitre_cwe_catalog_size": len(active_cwes),
        "deprecated_mitre_cwe_catalog_size": len(deprecated_cwes),
        "stores_audited": len(per_db),
        "all_quick_check_ok": all(x["quick_check_ok"] for x in per_db),
        "totals": {
            "primary_rows": tot_rows,
            "licensed_non_noassertion_rows": tot_licensed,
            "explicit_spdx_rows": tot_explicit_spdx,
            "commercial_safe_rows": tot_commercial_safe,
            "commercial_safe_pct": round(100.0 * tot_commercial_safe / max(1, tot_rows), 2),
            "stores_missing_source_column": stores_missing_source,
            "stores_missing_license_column": stores_missing_license,
            "content_hash_duplicates": tot_hash_dups,
            "title_duplicates": tot_title_dups,
            "malformed_titles": tot_malformed_titles,
            "rows_with_cwe_col": tot_with_cwe,
            "deprecated_cwe_mentions": tot_deprecated_cwe_refs,
            "mitre_category_cwe_mentions": tot_category_cwe_refs,
            "zero_padded_cwe_mentions": tot_zero_pad_cwe_refs,
            "unrecognized_cwe_mentions": tot_invalid_cwe_refs,
            "ctf_rows_leaking_in_production_stores": tot_ctf_leak_in_prod,
            "ctf_suspected_undetected_rows_in_production_stores": tot_ctf_undetected_in_prod,
            "contradiction_edges": tot_contradiction_edges,
            "unresolved_refs_net": tot_unresolved_refs_net,
            "cross_store_repo_license_conflicts": contradictions["repo_license_conflicts_count"],
            "cross_store_cve_cwe_conflicts": contradictions["cve_cwe_conflicts_count"],
            "cross_store_vrt_conflicts": contradictions["vrt_conflicts_count"],
        },
        "contradictions": contradictions,
        "stores": per_db,
    }


def build_isolated_enhanced_kb_copy(
    target_db_path: Path,
    strix_home: Path = STRIX_HOME,
    max_per_source: int = 4000,
) -> dict[str, Any]:
    """
    Build a strictly ISOLATED normalized SQLite+FTS5 copy with deterministic ordering,
    canonical cross-store deduplication, active CWE normalization, strict namespace & license isolation,
    and ZERO mutations to any production SQLite database.
    """
    active_cwes, _ = load_cwe_taxonomy_catalog(strix_home)
    resolved_target = target_db_path.resolve()
    resolved_home = strix_home.resolve()
    if resolved_target == resolved_home or resolved_home in resolved_target.parents:
        raise ValueError(
            f"Refusing to create/unlink isolated KB copy inside production STRIX root: {resolved_target}"
        )
    target_db_path.parent.mkdir(parents=True, exist_ok=True)
    if target_db_path.exists():
        target_db_path.unlink()

    out = sqlite3.connect(str(target_db_path))
    try:
        out.executescript(
            """
            CREATE TABLE kb_docs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                doc_id TEXT UNIQUE NOT NULL,
                namespace TEXT NOT NULL,
                source_db TEXT NOT NULL,
                source_repo TEXT NOT NULL,
                source_url TEXT,
                license TEXT NOT NULL,
                commercial_safe INTEGER NOT NULL,
                authority_tier TEXT NOT NULL,
                title TEXT NOT NULL,
                cwe_ids TEXT NOT NULL,
                cve_ids TEXT NOT NULL,
                body TEXT NOT NULL,
                content_hash TEXT NOT NULL
            );
            CREATE VIRTUAL TABLE kb_docs_fts USING fts5(
                title, cwe_ids, cve_ids, body,
                content='kb_docs', content_rowid='id', tokenize='porter unicode61'
            );
            """
        )

        seen_hashes: set[str] = set()
        seen_canonical_keys: set[str] = set()
        inserted = 0
        deduped = 0
        ctf_filtered_from_prod = 0

        def _canonical_dedup_key(ns: str, title_c: str, srepo: str, surl: str) -> str:
            t_low = title_c.lower()
            m_wstg = re.search(r"\b(wstg-[a-z]+-\d+)\b", f"{t_low} {surl.lower()}")
            if m_wstg:
                return f"{ns}|wstg:{m_wstg.group(1)}"
            m_mastg = re.search(r"\b(mastg-(?:test|tech)-\d+)\b", f"{t_low} {surl.lower()}")
            if m_mastg:
                return f"{ns}|mastg:{m_mastg.group(1)}"
            if "cheatsheet" in f"{srepo} {surl} {t_low}".lower():
                stem = re.sub(r"[^a-z0-9]+", "", t_low.replace("cheat sheet", "").replace("cheatsheet", ""))
                if len(stem) >= 4:
                    return f"{ns}|owasp_cs:{stem}"
            return ""

        def _insert_row(
            doc_id: str, ns: str, sdb: str, srepo: str, surl: str,
            lic: str, title: str, cwe_raw: str, cve_raw: str, body: str,
        ) -> None:
            nonlocal inserted, deduped
            title_c = re.sub(r"\s+", " ", (title or "").strip())
            if not title_c or _MALFORMED_TITLE_RE.search(title_c):
                return
            body_c = re.sub(r"\s+", " ", (body or "").strip())[:1600]
            h = hashlib.sha256(f"{ns}|{title_c.lower()}|{body_c[:400].lower()}".encode("utf-8")).hexdigest()[:24]
            ck = _canonical_dedup_key(ns, title_c, srepo, surl)
            if h in seen_hashes or (ck and ck in seen_canonical_keys):
                deduped += 1
                return
            seen_hashes.add(h)
            if ck:
                seen_canonical_keys.add(ck)

            # Properly normalize zero-padded CWEs (e.g. CWE-089 -> CWE-89)
            cwes = sorted({
                cid for m in CWE_RE.findall(f"{cwe_raw} {title_c} {body_c}")
                for cid in [normalize_cwe_id(m)]
                if cid and cid != "CWE-000" and (not active_cwes or cid in active_cwes)
            })
            cves = sorted({m.upper() for m in CVE_RE.findall(f"{cve_raw} {title_c} {body_c}")})
            lic_c = (lic or "NOASSERTION").strip() or "NOASSERTION"
            csafe = 1 if is_license_commercial_safe(lic_c) else 0
            srepo_low = (srepo or "").lower()
            if csafe and (any(k in srepo_low for k in _AUTHORITATIVE_SOURCE_MARKERS) or "mitre" in lic_c.lower()):
                tier = "authoritative_standard"
            elif csafe:
                tier = "verified_redistributable_reference"
            else:
                tier = "quarantined_license_reference"

            cur = out.execute(
                """INSERT OR IGNORE INTO kb_docs
                   (doc_id, namespace, source_db, source_repo, source_url, license, commercial_safe, authority_tier, title, cwe_ids, cve_ids, body, content_hash)
                   VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (doc_id, ns, sdb, srepo or sdb, surl or "", lic_c, csafe, tier, title_c, " ".join(cwes), " ".join(cves), body_c, h),
            )
            if cur.rowcount > 0:
                rowid = cur.lastrowid
                out.execute(
                    "INSERT INTO kb_docs_fts(rowid, title, cwe_ids, cve_ids, body) VALUES (?, ?, ?, ?, ?)",
                    (rowid, title_c, " ".join(cwes), " ".join(cves), body_c),
                )
                inserted += 1

        # 1. strix_kb.db (deterministic ORDER BY prioritizing authoritative standards)
        p_skb = strix_home / "knowledge-base/strix_kb.db"
        if p_skb.is_file():
            con = sqlite3.connect(f"file:{p_skb}?mode=ro", uri=True, timeout=3.0)
            try:
                rows = con.execute(
                    """SELECT doc_key, source_repo, source_url, license, title, external_id, substr(body, 1, 1400)
                       FROM docs
                       ORDER BY CASE WHEN LOWER(COALESCE(source_repo,'')) LIKE '%mitre%' OR LOWER(COALESCE(source_repo,'')) LIKE '%owasp%' THEN 0 ELSE 1 END, id
                       LIMIT ?""",
                    (max_per_source,),
                ).fetchall()
                for r in rows:
                    _insert_row(f"skb:{r[0]}", "production_security_kb", "strix_kb.db", r[1] or "", r[2] or "", r[3] or "", r[4] or "", r[5] or "", "", r[6] or "")
            finally:
                con.close()

        # 2. dual_kb_index.db (deterministic ORDER BY prioritizing official standards, excluding CTF!)
        p_dkb = strix_home / "external_knowledge/dual_kb_index.db"
        if p_dkb.is_file():
            con = sqlite3.connect(f"file:{p_dkb}?mode=ro", uri=True, timeout=3.0)
            try:
                ctf_filtered_from_prod += con.execute("SELECT COUNT(*) FROM kb_records WHERE LOWER(COALESCE(security_domain,'')) = 'ctf'").fetchone()[0]
                rows = con.execute(
                    """SELECT knowledge_id, source_id, source_url, source_license, normalized_title, cwe_text, summary_text
                       FROM kb_records
                       WHERE redistributable = 1 AND LOWER(COALESCE(security_domain,'')) != 'ctf'
                       ORDER BY CASE WHEN LOWER(COALESCE(source_id,'')) IN ('owasp_asvs','owasp_wstg','owasp_api_security','owasp_cheatsheet','owasp_mastg','cisa_kev','nist_sp800_53','mitre_d3fend','openssf_baseline','slsa_spec','cyclonedx_spec','spdx_spec','first_epss') THEN 0 ELSE 1 END, knowledge_id
                       LIMIT ?""",
                    (max_per_source,),
                ).fetchall()
                for r in rows:
                    if _UNDETECTED_CTF_RE.search(str(r[4] or "")) and "kaitai" not in str(r[1] or "").lower():
                        ctf_filtered_from_prod += 1
                        continue
                    _insert_row(f"dkb:{r[0]}", "production_security_kb", "dual_kb_index.db", r[1] or "", r[2] or "", r[3] or "", r[4] or "", r[5] or "", "", r[6] or "")
            finally:
                con.close()

        # 3. anthropic_and_burpai_index.db (deterministic ORDER BY)
        p_akb = strix_home / "external_knowledge/anthropic_and_burpai_index.db"
        if p_akb.is_file():
            con = sqlite3.connect(f"file:{p_akb}?mode=ro", uri=True, timeout=3.0)
            try:
                rows = con.execute(
                    """SELECT record_id, source_repo, source_path, source_license, title, cwe_ids_json, cve_ids_json, substr(COALESCE(summary,'') || ' ' || COALESCE(body_excerpt,''), 1, 1400)
                       FROM ext_knowledge_records
                       WHERE redistributable = 1
                       ORDER BY record_id
                       LIMIT ?""",
                    (max_per_source,),
                ).fetchall()
                for r in rows:
                    _insert_row(f"akb:{r[0]}", "production_security_kb", "anthropic_and_burpai_index.db", r[1] or "", r[2] or "", r[3] or "", r[4] or "", r[5] or "", r[6] or "", r[7] or "")
            finally:
                con.close()

        # 4. OSV advisories from cve_cache.db (fail-closed: missing license defaults to NOASSERTION, NOT fabricated CC-BY-4.0)
        p_cve = strix_home / "knowledge/cve_cache.db"
        if p_cve.is_file():
            con = sqlite3.connect(f"file:{p_cve}?mode=ro", uri=True, timeout=3.0)
            try:
                for r in con.execute("SELECT ghsa_id, cve_id, package_name, ecosystem, summary, cwe_ids_json, source_license FROM osv_advisories ORDER BY ghsa_id").fetchall():
                    lic_val = str(r[6] or "").strip() or "NOASSERTION"
                    _insert_row(f"osv:{r[0]}", "production_security_kb", "cve_cache.db", f"OSV/{r[3]}", "", lic_val, f"{r[0]} {r[2]} ({r[3]})", r[5] or "", f"{r[0]} {r[1] or ''}", r[4] or "")
            finally:
                con.close()

        # 5. Educational CTF records in strictly separated `educational_ctf` namespace
        p_ctf = strix_home / "external_knowledge/ctf_edu_library/strix_ctf_edu_kb.db"
        if p_ctf.is_file():
            con = sqlite3.connect(f"file:{p_ctf}?mode=ro", uri=True, timeout=3.0)
            try:
                for r in con.execute("SELECT record_id, source_repository, license, concept_name, cwe_references, substr(COALESCE(defensive_implications,'') || ' ' || COALESCE(content_excerpt,''), 1, 1200) FROM ctf_edu_records ORDER BY record_id").fetchall():
                    _insert_row(f"ctf:{r[0]}", "educational_ctf", "strix_ctf_edu_kb.db", r[1] or "ctf_edu", "", r[2] or "", r[3] or "", r[4] or "", "", r[5] or "")
            finally:
                con.close()

        out.execute("CREATE INDEX IF NOT EXISTS idx_kb_docs_ns_cs ON kb_docs(namespace, commercial_safe)")
        out.commit()
        ns_counts = dict(out.execute("SELECT namespace, COUNT(*) FROM kb_docs GROUP BY namespace").fetchall())
    finally:
        out.close()

    return {
        "isolated_db_path": str(target_db_path),
        "production_dbs_mutated": 0,
        "inserted_docs": inserted,
        "deduplicated_removed": deduped,
        "ctf_rows_excluded_from_production": ctf_filtered_from_prod,
        "namespace_counts": ns_counts,
    }


def _close_ro_conn_box(box: list[sqlite3.Connection | None]) -> None:
    con = box[0]
    box[0] = None
    if con is not None:
        try:
            con.close()
        except Exception:
            pass


class GroundedKBRetriever:
    """
    Hybrid FTS5 BM25 + TF-IDF Cosine (pre-partitioned float32 CSC dot) + CWE/CVE Entity RRF retriever
    with weakref GC-safe connection finalization (zero atexit leak!), punctuation-aware tokenization,
    stopword filtering, calibrated entity boosts, and deterministic tie-breaking.
    """

    def __init__(self, db_path: Path):
        self.db_path = Path(db_path)
        self._docs: list[dict[str, Any]] = []
        self._doc_cwes: list[frozenset[str]] = []
        self._doc_cves: list[frozenset[str]] = []
        self._doc_title_cwes: list[frozenset[str]] = []
        self._doc_title_cves: list[frozenset[str]] = []
        self._vectorizer: Any = None
        self._partitions: dict[tuple[str, bool], tuple[dict[str, int], list[str], Any]] = {}
        self._cwe_inv: dict[tuple[str, bool, str], list[str]] = defaultdict(list)
        self._cve_inv: dict[tuple[str, bool, str], list[str]] = defaultdict(list)
        self._db_lock = threading.Lock()
        self._conn_box: list[sqlite3.Connection | None] = [None]
        self._closed = False
        self._finalizer = weakref.finalize(self, _close_ro_conn_box, self._conn_box)
        self._load_index()

    def __enter__(self) -> GroundedKBRetriever:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    def close(self) -> None:
        with self._db_lock:
            self._closed = True
            _close_ro_conn_box(self._conn_box)
        self._finalizer.detach()

    def _get_ro_con(self) -> sqlite3.Connection:
        if self._closed:
            raise RuntimeError("GroundedKBRetriever is closed")
        con = self._conn_box[0]
        if con is None:
            con = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True, timeout=3.0, check_same_thread=False)
            try:
                con.execute("PRAGMA cache_size=-4000")
            except sqlite3.Error:
                pass
            self._conn_box[0] = con
        return con

    def _load_index(self) -> None:
        con = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True, timeout=3.0)
        con.row_factory = sqlite3.Row
        try:
            self._docs = [dict(r) for r in con.execute("SELECT * FROM kb_docs ORDER BY id").fetchall()]
        finally:
            con.close()

        self._doc_cwes = []
        self._doc_cves = []
        self._doc_title_cwes = []
        self._doc_title_cves = []
        namespaces: set[str] = set()
        for d in self._docs:
            namespaces.add(d["namespace"])
            self._doc_cwes.append(frozenset(d["cwe_ids"].split()) if d.get("cwe_ids") else frozenset())
            self._doc_cves.append(frozenset(d["cve_ids"].split()) if d.get("cve_ids") else frozenset())
            t_str = str(d.get("title") or "")
            self._doc_title_cwes.append(frozenset(normalize_cwe_id(m) for m in CWE_RE.findall(t_str)))
            self._doc_title_cves.append(frozenset(m.upper() for m in CVE_RE.findall(t_str)))

        if self._docs:
            import numpy as np
            from sklearn.feature_extraction.text import TfidfVectorizer

            corpus = [f"{d['title']} {d['cwe_ids']} {d['cve_ids']} {d['body']}" for d in self._docs]
            self._vectorizer = TfidfVectorizer(
                max_features=12000, ngram_range=(1, 2), sublinear_tf=True, stop_words="english", dtype=np.float32
            )
            full_csr = self._vectorizer.fit_transform(corpus)

            for ns in namespaces:
                for cs_only in (True, False):
                    elig_by_id: dict[str, int] = {}
                    elig_ids: list[str] = []
                    elig_idx: list[int] = []
                    for idx, d in enumerate(self._docs):
                        if d["namespace"] != ns:
                            continue
                        if cs_only and not d["commercial_safe"]:
                            continue
                        did = d["doc_id"]
                        elig_by_id[did] = idx
                        elig_ids.append(did)
                        elig_idx.append(idx)
                        for cid in self._doc_cwes[idx]:
                            self._cwe_inv[(ns, cs_only, cid)].append(did)
                        for vid in self._doc_cves[idx]:
                            self._cve_inv[(ns, cs_only, vid)].append(did)
                    sub_csc = full_csr[elig_idx].tocsc() if elig_idx else None
                    self._partitions[(ns, cs_only)] = (elig_by_id, elig_ids, sub_csc)
            # Release duplicate full CSR matrix immediately (saves ~50% matrix RAM!)
            del full_csr

    @staticmethod
    def _tokenize_fts_query(q_clean: str, q_cwes: set[str], q_cves: set[str]) -> list[str]:
        # Always preserve explicit CVE/CWE identifiers first so long natural-language queries never truncate them!
        out: list[str] = []
        seen: set[str] = set()
        for tok in sorted(q_cves) + sorted(q_cwes):
            low = tok.lower()
            if low not in seen:
                seen.add(low)
                out.append(tok)
        # Split on punctuation (preserving hyphenated tokens like CWE-89, OAuth2/OIDC -> OAuth2, OIDC)
        for raw in re.findall(r"[A-Za-z0-9]+(?:-[A-Za-z0-9]+)*", q_clean):
            low = raw.lower()
            if len(raw) < 2 or low in _FTS_STOPWORDS or low in seen:
                continue
            seen.add(low)
            out.append(raw)
            if len(out) >= 12:
                break
        return out[:12]

    def retrieve(
        self,
        query: str,
        *,
        namespace: str = "production_security_kb",
        commercial_safe_only: bool = True,
        top_k: int = 5,
        mode: str = "hybrid_rrf",
    ) -> dict[str, Any]:
        t0 = time.perf_counter()
        if mode not in ("hybrid_rrf", "fts_only"):
            raise ValueError(f"Unsupported retrieval mode: {mode!r} (expected 'hybrid_rrf' or 'fts_only')")
        k_eff = max(0, int(top_k))
        q_clean = str(query or "").strip()
        q_cwes = {normalize_cwe_id(m) for m in CWE_RE.findall(q_clean) if normalize_cwe_id(m) != "CWE-000"}
        q_cves = {m.upper() for m in CVE_RE.findall(q_clean)}
        part = self._partitions.get((namespace, bool(commercial_safe_only)))
        if part is None or k_eff == 0:
            return {
                "query": q_clean, "mode": mode, "namespace": namespace,
                "commercial_safe_only": commercial_safe_only,
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
                "hits_count": 0, "hits": [], "fts_degraded": False,
            }
        eligible_by_id, eligible_ids, sub_csc = part

        # 1. SQLite FTS5 BM25 ranking
        fts_ranks: dict[str, int] = {}
        fts_degraded = False
        tokens = self._tokenize_fts_query(q_clean, q_cwes, q_cves)
        if tokens:
            fts_q = " OR ".join(f'"{t}"' for t in tokens)
            try:
                with self._db_lock:
                    con = self._get_ro_con()
                    rows = con.execute(
                        """SELECT d.doc_id, bm25(kb_docs_fts, 8.0, 6.0, 6.0, 1.0) AS sc
                           FROM kb_docs_fts
                           JOIN kb_docs d ON d.id = kb_docs_fts.rowid
                           WHERE kb_docs_fts MATCH ? AND d.namespace = ?
                             AND (? = 0 OR d.commercial_safe = 1)
                           ORDER BY sc ASC, d.doc_id ASC
                           LIMIT 40""",
                        (fts_q, namespace, 1 if commercial_safe_only else 0),
                    ).fetchall()
                for rank, (did, _) in enumerate(rows, start=1):
                    fts_ranks[did] = rank
            except sqlite3.Error:
                fts_degraded = True

        # 2. Pre-partitioned float32 CSC sparse cosine dot product
        tfidf_ranks: dict[str, int] = {}
        if mode == "hybrid_rrf" and self._vectorizer is not None and sub_csc is not None and eligible_ids:
            import numpy as np
            qv = self._vectorizer.transform([q_clean])
            if qv.nnz > 0:
                n_elig = len(eligible_ids)
                sims = np.zeros(n_elig, dtype=np.float32)
                indptr = sub_csc.indptr
                indices = sub_csc.indices
                data = sub_csc.data
                for col, w in zip(qv.indices, qv.data):
                    s0, s1 = indptr[col], indptr[col + 1]
                    if s1 > s0:
                        sims[indices[s0:s1]] += data[s0:s1] * w
                k_top = min(40, n_elig)
                if k_top < n_elig:
                    top_idx = np.argpartition(-sims, k_top)[:k_top]
                    order = top_idx[np.argsort(-sims[top_idx], kind="stable")]
                else:
                    order = np.argsort(-sims, kind="stable")
                for rank, pos in enumerate(order, start=1):
                    if sims[pos] > 0.01:
                        tfidf_ranks[eligible_ids[int(pos)]] = rank

        # 3. Pyserini RRF (k=40) + calibrated entity & authority boosts (strictly gated on hybrid_rrf!)
        rrf_k = 40.0
        scored: list[tuple[float, dict[str, Any]]] = []
        cand_ids = set(fts_ranks.keys())
        cs_flag = bool(commercial_safe_only)
        if mode == "hybrid_rrf":
            cand_ids.update(tfidf_ranks.keys())
            for cid in q_cwes:
                cand_ids.update(self._cwe_inv.get((namespace, cs_flag, cid), ()))
            for vid in q_cves:
                cand_ids.update(self._cve_inv.get((namespace, cs_flag, vid), ()))

        for did in sorted(cand_ids):
            idx = eligible_by_id.get(did)
            if idx is None:
                continue
            d = self._docs[idx]
            score = 0.0
            if did in fts_ranks:
                score += 1.0 / (rrf_k + fts_ranks[did])
            if mode == "hybrid_rrf" and did in tfidf_ranks:
                score += 1.15 / (rrf_k + tfidf_ranks[did])
            if mode == "hybrid_rrf":
                if q_cwes:
                    t_cwe_hit = len(q_cwes & self._doc_title_cwes[idx])
                    b_cwe_hit = len(q_cwes & self._doc_cwes[idx])
                    if t_cwe_hit:
                        score += 0.028 * (1.0 + 0.15 * min(3, t_cwe_hit - 1))
                    elif b_cwe_hit:
                        score += 0.016 * (1.0 + 0.15 * min(3, b_cwe_hit - 1))
                if q_cves:
                    t_cve_hit = len(q_cves & self._doc_title_cves[idx])
                    b_cve_hit = len(q_cves & self._doc_cves[idx])
                    if t_cve_hit:
                        score += 0.036 * (1.0 + 0.15 * min(3, t_cve_hit - 1))
                    elif b_cve_hit:
                        score += 0.020 * (1.0 + 0.15 * min(3, b_cve_hit - 1))
                if d["authority_tier"] == "authoritative_standard":
                    score += 0.010
            scored.append((score, d))

        scored.sort(key=lambda x: (-x[0], x[1]["doc_id"]))
        hits = []
        for sc, d in scored[:k_eff]:
            hits.append({
                "doc_id": d["doc_id"],
                "title": d["title"],
                "namespace": d["namespace"],
                "source_db": d["source_db"],
                "source_repo": d["source_repo"],
                "license": d["license"],
                "commercial_safe": bool(d["commercial_safe"]),
                "authority_tier": d["authority_tier"],
                "cwe_ids": d["cwe_ids"].split() if d["cwe_ids"] else [],
                "cve_ids": d["cve_ids"].split() if d["cve_ids"] else [],
                "score": round(sc, 5),
                "snippet": d["body"][:320],
                "citation": f"[{d['doc_id']}|{d['source_repo']}|{d['license']}]",
            })

        return {
            "query": q_clean, "mode": mode, "namespace": namespace,
            "commercial_safe_only": commercial_safe_only,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 2),
            "hits_count": len(hits), "hits": hits, "fts_degraded": fts_degraded,
        }
