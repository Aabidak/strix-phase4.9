"""
Hybrid STRIX Phase 7.3 / v8.0 5-Hour Assurance — Deterministic Pre-AI Evidence Assurance & Finding Validation Gate.

Clean-room defensive adoption of:
  - OASIS SARIF 2.1.0 structural result & partialFingerprint validation
  - in-toto Attestation Framework subject-digest-to-predicate provenance binding
  - OpenVEX `not_affected` structured justification taxonomy
  - Open Policy Agent (OPA) declarative fail-closed policy gating

Guarantees:
  1. Deterministic evidence checks ALWAYS execute BEFORE accepting any AI-generated conclusion.
  2. AI output can NEVER override evidence integrity, authorization, missing artifact,
     contradiction, cross-project boundary, or AG-12 independent verifier requirements.
  3. Strictly preserves the 5 canonical states:
       Confirmed | Unverified | Inconclusive | False positive | Interrupted review
  4. Zero autonomous exploitation, vulnerability reproduction, or attack-chain generation.
"""
from __future__ import annotations

import datetime
import hashlib
import json
import re
from pathlib import Path
from typing import Any

import jsonschema

from nexus.v8_intelligence.knowledge_assurance import (
    CWE_EXACT_RE,
    load_cwe_taxonomy_catalog,
    normalize_cwe_id,
)

CANONICAL_FIVE_STATES = (
    "Confirmed",
    "Unverified",
    "Inconclusive",
    "False positive",
    "Interrupted review",
)

OPENVEX_JUSTIFICATIONS = (
    "component_not_present",
    "vulnerable_code_not_present",
    "vulnerable_code_not_in_execute_path",
    "vulnerable_code_cannot_be_controlled_by_adversary",
    "inline_mitigations_already_exist",
)

SARIF_RESULT_MINIMAL_SCHEMA = {
    "type": "object",
    "required": ["ruleId", "level", "message", "locations", "partialFingerprints"],
    "properties": {
        "ruleId": {"type": "string", "minLength": 2},
        "level": {"enum": ["error", "warning", "note", "none"]},
        "message": {
            "type": "object",
            "required": ["text"],
            "properties": {"text": {"type": "string", "minLength": 5}},
        },
        "locations": {
            "type": "array",
            "minItems": 1,
            "items": {
                "type": "object",
                "required": ["physicalLocation"],
            },
        },
        "partialFingerprints": {
            "type": "object",
            "required": ["primaryLocationLineHash"],
        },
    },
}

CONTRADICTORY_REFUTATION_RE = re.compile(
    r"\b(?:not vulnerable|false positive|mitigated|properly sanitized|parameterized query enforced|"
    r"control enforced|access denied|403 forbidden|401 unauthorized|waf blocked|remediation verified|"
    r"cannot be reproduced|not reproducible|no evidence of|benign response|safe control)\b",
    re.I,
)

# Explicit differential baseline vs unauthorized bypass proof (prevents false-FP on legitimate IDOR/AuthZ diffs)
_DIFFERENTIAL_CONTROL_PASS_RE = re.compile(
    r"\b(?:unauthenticated|anonymous|baseline|control\s+request|without\s+token)\b[^.;\n]{0,120}\b(?:401|403|unauthorized|forbidden|denied)\b"
    r"[\s\S]{0,200}\b(?:while|whereas|but|however|compared\s+to|authenticated|user\s*b|cross-user|cross-tenant|tampered|privileged)\b"
    r"[^.;\n]{0,160}\b(?:200\s*ok|http\s*200|returned\s+200|succeeded|unauthorized\s+access|leaked|exposed|disclosed|bypass(?:ed)?)\b",
    re.I,
)
_EXPLICIT_REFUTATION_STRONG_RE = re.compile(
    r"\b(?:not vulnerable|false positive|mitigated|properly sanitized|parameterized query enforced|"
    r"remediation verified|cannot be reproduced|not reproducible|no evidence of|benign response|safe control)\b",
    re.I,
)

HEADER_OR_INFO_ONLY_RE = re.compile(
    r"\b(?:missing security header|x-frame-options|x-content-type-options|strict-transport-security|"
    r"content-security-policy header|server header disclosure|banner disclosure|cookie missing samesite|"
    r"autocomplete enabled|robots\.txt)\b",
    re.I,
)

CWE_CLASS_KEYWORDS: dict[str, tuple[str, ...]] = {
    "CWE-89": ("sql", "sqli", "query", "database", "select", "union", "orm"),
    "CWE-79": ("xss", "cross-site scripting", "script", "dom", "html injection", "reflected", "stored"),
    "CWE-78": ("command injection", "os command", "shell", "subprocess", "rce", "exec"),
    "CWE-22": ("path traversal", "directory traversal", "lfi", "file inclusion", "../", "arbitrary file"),
    "CWE-918": ("ssrf", "server-side request forgery", "metadata", "internal http", "outbound request"),
    "CWE-639": ("idor", "bola", "object reference", "object level", "broken object", "horizontal privilege", "ownership"),
    "CWE-287": ("authentication", "auth bypass", "login", "jwt", "session", "credential"),
    "CWE-285": ("authorization", "rbac", "privilege", "access control", "permission", "bfla"),
    "CWE-352": ("csrf", "cross-site request forgery", "anti-csrf", "state-changing"),
    "CWE-502": ("deserialization", "pickle", "yaml.load", "marshal", "unserialize", "gadget"),
    "CWE-693": ("header", "csp", "hsts", "x-frame", "protection mechanism", "cookie flag"),
    "CWE-798": ("hardcoded", "secret", "api key", "password", "credential", "token leak"),
    "CWE-942": ("cors", "access-control-allow-origin", "cross-origin"),
}

UNAUTHORIZED_VERIFIER_TOKENS = (
    "missing_verifier", "missing-verifier", "missing verifier", "unverified", "not_verified",
    "ai_advisory", "ai-advisory", "unknown", "placeholder", "proposer", "auto_llm", "llm_verif",
    "self_verif", "fake",
)

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_ENTERPRISE_PROJECT_PATH_RE = re.compile(r"enterprise_projects[/\\]([A-Za-z0-9_-]+)[/\\]")
_SENSITIVE_PATH_PREFIXES = ("/etc/", "/proc/", "/sys/", "/root/", "/var/run/", "/dev/")
_SENSITIVE_PATH_TOKENS = (
    "/.ssh/", "/.aws/", "/.gnupg/", "/.kube/", "/keys/",
    "config.json", "secrets.json", ".env", "id_rsa", "id_ed25519", ".pem", ".key", "shadow", "passwd",
)
_MAX_ARTIFACT_BYTES = 10 * 1024 * 1024  # 10 MiB bounded read
_MAX_ERR_ECHO = 64


def _trunc(val: Any, limit: int = _MAX_ERR_ECHO) -> str:
    s = str(val or "").strip()
    return s[:limit] + ("..." if len(s) > limit else "")


def _parse_bool(val: Any, *, default: bool = False) -> tuple[bool, bool]:
    """Strict boolean parser: returns `(parsed_bool, is_valid_bool_repr)` so `\"false\"` NEVER evaluates True!"""
    if isinstance(val, bool):
        return val, True
    if val is None:
        return default, True
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        if val in (0, 1):
            return bool(val), True
        return default, False
    if isinstance(val, str):
        s = val.strip().lower()
        if s in ("true", "1", "yes", "y"):
            return True, True
        if s in ("false", "0", "no", "n", "", "none", "null"):
            return False, True
        return default, False
    return default, False


def _kw_match(keyword: str, text: str) -> bool:
    """Word-boundary keyword match (prevents `'script'` matching `'description'`)."""
    kw = keyword.lower()
    if re.search(r"[^a-z0-9_]", kw):
        return kw in text
    return bool(re.search(rf"(?<![a-z0-9_]){re.escape(kw)}(?![a-z0-9_])", text))


def _parse_timestamp_utc(raw: Any) -> tuple[float | None, bool]:
    """Return `(epoch_seconds_or_None, is_valid)`. Empty/None is valid (absent); malformed/negative is invalid."""
    if raw is None or raw == "":
        return None, True
    if isinstance(raw, bool):
        return None, False
    if isinstance(raw, (int, float)):
        if raw < 0 or raw > 4102444800:  # negative or > year 2100
            return None, False
        return float(raw), True
    if isinstance(raw, str):
        s = raw.strip()
        if not s:
            return None, True
        try:
            dt = datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))
            ts = dt.timestamp()
            if ts < 0 or ts > 4102444800:
                return None, False
            return ts, True
        except Exception:
            return None, False
    return None, False


def _is_sensitive_artifact_path(pth: Path, resolved: Path) -> bool:
    for cand in (str(pth), str(resolved)):
        c_low = cand.lower()
        if any(c_low.startswith(pref) for pref in _SENSITIVE_PATH_PREFIXES):
            return True
        name_low = Path(cand).name.lower()
        if any(tok in c_low for tok in ("/.ssh/", "/.aws/", "/.gnupg/", "/.kube/", "/.strix/keys/")):
            return True
        if name_low in ("config.json", "secrets.json", ".env", "id_rsa", "id_ed25519", "passwd", "shadow"):
            return True
        if name_low.endswith((".pem", ".key", ".p12", ".pfx")):
            return True
    return False


def _hash_file_bounded(p: Path, max_bytes: int = _MAX_ARTIFACT_BYTES) -> tuple[str | None, str | None]:
    """Stream-hash a file with an upper byte bound inside try/except OSError."""
    try:
        st = p.stat()
        if st.st_size <= 0:
            return None, "missing_or_empty_artifact"
        if st.st_size > max_bytes:
            return None, "artifact_exceeds_size_limit"
        h = hashlib.sha256()
        total = 0
        with p.open("rb") as fh:
            while True:
                chunk = fh.read(65536)
                if not chunk:
                    break
                total += len(chunk)
                if total > max_bytes:
                    return None, "artifact_exceeds_size_limit"
                h.update(chunk)
        if total == 0:
            return None, "missing_or_empty_artifact"
        return h.hexdigest(), None
    except OSError:
        return None, "artifact_unreadable_oserror"


def compute_canonical_fingerprint(finding: dict[str, Any]) -> str:
    """Deterministic SARIF-style canonical partialFingerprint for idempotent deduplication."""
    ep = re.sub(r"\?.*$", "", str(finding.get("endpoint") or finding.get("location") or "").strip().lower()).rstrip("/")
    cwe = normalize_cwe_id(str(finding.get("cwe") or ""))
    param = str(finding.get("parameter") or finding.get("sink") or "").strip().lower()
    method = str(finding.get("http_method") or finding.get("method") or "").strip().upper()
    title_norm = re.sub(r"[^a-z0-9]+", " ", str(finding.get("title") or "").lower()).strip()
    key = f"{ep}|{method}|{cwe}|{param}" if (ep and cwe) else f"{ep}|{cwe}|{title_norm[:80]}"
    return hashlib.sha256(key.encode("utf-8")).hexdigest()[:24]


def validate_sarif_210_fragment(sarif_result: dict[str, Any]) -> dict[str, Any]:
    """Validate a finding's SARIF 2.1.0 result representation using installed jsonschema."""
    try:
        jsonschema.validate(instance=sarif_result, schema=SARIF_RESULT_MINIMAL_SCHEMA)
        return {"valid": True, "errors": []}
    except jsonschema.ValidationError as ex:
        return {"valid": False, "errors": [ex.message]}


def _is_authorized_independent_verifier(verifier: str, original_agent: str) -> tuple[bool, list[str]]:
    """Unified strict AG-12 independent verifier authorization check (blocks aliases, same-team & wrapped delegates)."""
    v = str(verifier or "").strip()
    o = str(original_agent or "").strip()
    v_low = v.lower()
    if not v or v_low in ("none", "null", "n/a"):
        return False, ["missing_reviewer_identity"]
    if any(bad in v_low for bad in UNAUTHORIZED_VERIFIER_TOKENS):
        return False, [f"unauthorized_verifier_identity:{_trunc(v)}"]
    if o and v_low == o.lower():
        return False, ["self_verification_blocked"]
    if re.search(r"\bwave-\d+-agent-\d+\b", v_low):
        return False, ["wrapped_peer_discovery_agent_not_independent_ag12"]

    # Inspect ALL (), [], and / delegate segments
    for m_wrap in re.finditer(r"[\(\[]([^\(\)\[\]]+)[\)\]]", v_low):
        inner = m_wrap.group(1).split(":", 1)[0].strip()
        if inner and not re.match(
            r"^(?:ag-?12|verification[-_\s]?team|independent[-_\s]?verifier|exhaustive[-_\s]?verifier)\b",
            inner,
        ):
            return False, [f"wrapped_non_ag12_delegate_blocked:{_trunc(inner, 48)}"]
    if "/" in v_low:
        for seg in v_low.split("/")[1:]:
            seg_c = seg.split(":", 1)[0].strip()
            if seg_c and not re.match(
                r"^(?:ag-?12|verification[-_\s]?team|independent[-_\s]?verifier|exhaustive[-_\s]?verifier)\b",
                seg_c,
            ):
                return False, [f"wrapped_non_ag12_delegate_blocked:{_trunc(seg_c, 48)}"]

    try:
        from nexus.finding_accuracy import _agents_conflict_or_unauthorized_verifier
        same, auth, fa_reasons = _agents_conflict_or_unauthorized_verifier(o, v)
        if same or not auth:
            return False, [_trunc(r, 80) for r in (fa_reasons or [f"non_ag12_verifier_role:{_trunc(v)}"])]
        return True, []
    except Exception:
        is_ag12 = bool(
            re.match(
                r"^(?:ag-?12|verification[-_\s]?team(?:[-_\s]?lead)?|independent[-_\s]?verifier|ag-12-exhaustive-verifier|exhaustive[-_\s]?verifier)(?:$|\b|[-_:\s])",
                v_low,
            )
        )
        if not is_ag12:
            return False, [f"non_ag12_verifier_role:{_trunc(v)}"]
        return True, []


def select_authoritative_verification_record(vlist: list[dict[str, Any]]) -> dict[str, Any]:
    """Select the newest authorized AG-12 verification record (never letting an unverified newer row mask a valid one)."""
    if not vlist:
        return {}
    for vr in vlist:
        if not isinstance(vr, dict):
            continue
        ok, _ = _is_authorized_independent_verifier(
            str(vr.get("verifier_agent") or ""),
            str(vr.get("original_agent") or ""),
        )
        if ok:
            return vr
    return vlist[0] if isinstance(vlist[0], dict) else {}


def _verify_artifact_provenance(
    finding: dict[str, Any],
    *,
    expected_project_id: str | None = None,
    expected_run_id: str | None = None,
    allowed_artifact_root: str | Path | None = None,
) -> dict[str, Any]:
    """in-toto subject-digest style verification of supporting evidence artifacts on disk with boundary checks."""
    raw_refs = finding.get("evidence_artifacts")
    malformed_entries = 0
    if raw_refs is None:
        refs: list[Any] = []
    elif isinstance(raw_refs, (str, dict)):
        refs = [raw_refs]
    elif isinstance(raw_refs, list):
        refs = raw_refs
    else:
        return {
            "has_artifacts": False,
            "verified_count": 0,
            "missing_files": [],
            "hash_mismatches": [],
            "non_file_refs": [],
            "boundary_violations": ["malformed_evidence_artifacts_container"],
            "provenance_ok": False,
            "reasons": ["malformed_evidence_artifacts_container"],
        }

    if not refs:
        return {
            "has_artifacts": False,
            "verified_count": 0,
            "missing_files": [],
            "hash_mismatches": [],
            "non_file_refs": [],
            "boundary_violations": [],
            "provenance_ok": False,
            "reasons": ["missing_supporting_artifacts"],
        }

    root_resolved: Path | None = None
    if allowed_artifact_root is not None:
        try:
            root_resolved = Path(allowed_artifact_root).resolve()
        except Exception:
            root_resolved = None

    verified = 0
    missing: list[str] = []
    mismatches: list[str] = []
    non_file: list[str] = []
    boundary_violations: list[str] = []
    reasons: list[str] = []

    for item in refs:
        if isinstance(item, str):
            item = {"path": item}
        if not isinstance(item, dict):
            malformed_entries += 1
            reasons.append("malformed_artifact_entry")
            continue

        # Cross-project / cross-run metadata check on each artifact entry
        art_pid = str(item.get("project_id") or "").strip()
        art_rid = str(item.get("run_id") or "").strip()
        if expected_project_id and art_pid and art_pid != str(expected_project_id).strip():
            boundary_violations.append(f"artifact_project_mismatch:{_trunc(art_pid, 32)}")
            reasons.append(f"artifact_cross_project_contamination:{_trunc(art_pid, 32)}")
            continue
        if expected_run_id and art_rid and art_rid != str(expected_run_id).strip():
            boundary_violations.append(f"artifact_run_mismatch:{_trunc(art_rid, 32)}")
            reasons.append(f"artifact_cross_run_contamination:{_trunc(art_rid, 32)}")
            continue

        pth_str = str(item.get("path") or "").strip()
        exp_sha = str(item.get("sha256") or "").strip().lower()
        inline_content = item.get("inline_content")

        if pth_str and not (pth_str.startswith("/") or pth_str.startswith("./")):
            non_file.append(_trunc(pth_str))
            reasons.append(f"non_file_evidence_ref:{_trunc(pth_str, 48)}")
            continue

        if pth_str:
            p = Path(pth_str)
            # Symlink check (CWE-59)
            try:
                is_sym = p.is_symlink()
                resolved = p.resolve()
            except OSError:
                missing.append(_trunc(pth_str))
                reasons.append(f"artifact_path_resolution_error:{_trunc(p.name, 48)}")
                continue
            if is_sym:
                boundary_violations.append(_trunc(pth_str))
                reasons.append(f"symlink_artifact_rejected:{_trunc(p.name, 48)}")
                continue
            if _is_sensitive_artifact_path(p, resolved):
                boundary_violations.append(_trunc(pth_str))
                reasons.append(f"sensitive_path_artifact_rejected:{_trunc(p.name, 48)}")
                continue
            if expected_project_id:
                m_ep = _ENTERPRISE_PROJECT_PATH_RE.search(str(resolved)) or _ENTERPRISE_PROJECT_PATH_RE.search(pth_str)
                if m_ep and m_ep.group(1) != str(expected_project_id).strip():
                    boundary_violations.append(_trunc(pth_str))
                    reasons.append(f"cross_project_artifact_path_rejected:{_trunc(m_ep.group(1), 32)}")
                    continue
            if root_resolved is not None:
                try:
                    resolved.relative_to(root_resolved)
                except ValueError:
                    boundary_violations.append(_trunc(pth_str))
                    reasons.append(f"artifact_outside_allowed_root:{_trunc(p.name, 48)}")
                    continue

            if not resolved.is_file():
                missing.append(_trunc(pth_str))
                reasons.append(f"missing_or_empty_artifact:{_trunc(p.name, 48)}")
                continue

            if not exp_sha:
                mismatches.append(_trunc(pth_str))
                reasons.append(f"missing_artifact_sha256_digest:{_trunc(p.name, 48)}")
                continue
            if not _HEX64_RE.fullmatch(exp_sha):
                mismatches.append(_trunc(pth_str))
                reasons.append(f"malformed_artifact_sha256_digest:{_trunc(p.name, 48)}")
                continue

            actual_sha, err_code = _hash_file_bounded(resolved)
            if err_code is not None or actual_sha is None:
                missing.append(_trunc(pth_str))
                reasons.append(f"{err_code or 'missing_or_empty_artifact'}:{_trunc(p.name, 48)}")
                continue
            if actual_sha != exp_sha:
                mismatches.append(_trunc(pth_str))
                reasons.append(f"sha256_integrity_mismatch:{_trunc(p.name, 48)}")
                continue
            verified += 1
        elif isinstance(inline_content, str) and inline_content.strip():
            actual_sha = hashlib.sha256(inline_content.encode("utf-8")).hexdigest()
            if exp_sha:
                if not _HEX64_RE.fullmatch(exp_sha) or actual_sha != exp_sha:
                    mismatches.append("inline_evidence")
                    reasons.append("sha256_integrity_mismatch:inline_evidence")
                    continue
            verified += 1
        else:
            missing.append("empty_ref")
            reasons.append("missing_supporting_artifacts")

    ok = (
        verified > 0
        and not missing
        and not mismatches
        and not non_file
        and not boundary_violations
        and malformed_entries == 0
    )
    return {
        "has_artifacts": verified > 0,
        "verified_count": verified,
        "missing_files": missing,
        "hash_mismatches": mismatches,
        "non_file_refs": non_file,
        "boundary_violations": boundary_violations,
        "provenance_ok": ok,
        "reasons": reasons,
    }


class DeterministicEvidenceGate:
    """
    OPA-inspired deterministic fail-closed policy gate for security finding validation.
    Runs BEFORE any AI advisory output is accepted and enforces all Phase 7.3 + 5-hour sprint checks.
    """

    def __init__(self, valid_cwes: set[str] | None = None, deprecated_cwes: set[str] | None = None):
        if valid_cwes is not None:
            self.valid_cwes = set(valid_cwes)
            self.deprecated_cwes = set(deprecated_cwes) if deprecated_cwes is not None else set()
        else:
            active, depr = load_cwe_taxonomy_catalog()
            self.valid_cwes = active
            self.deprecated_cwes = depr if deprecated_cwes is None else set(deprecated_cwes)

    def validate_finding(
        self,
        finding: dict[str, Any],
        *,
        ai_proposed_state: str | None = None,
        seen_fingerprints: set[str] | None = None,
        expected_project_id: str | None = None,
        expected_run_id: str | None = None,
        allowed_artifact_root: str | Path | None = None,
    ) -> dict[str, Any]:
        policy_failures: list[str] = []
        warnings: list[str] = []

        ai_norm_low = str(ai_proposed_state or "").strip().lower() if ai_proposed_state is not None else ""

        if not isinstance(finding, dict):
            return {
                "finding_id": "malformed",
                "canonical_state": "Unverified",
                "fingerprint": hashlib.sha256(b"malformed").hexdigest()[:24],
                "is_duplicate": False,
                "evidence_completeness_score": 0.0,
                "provenance": {
                    "has_artifacts": False, "verified_count": 0, "missing_files": [],
                    "hash_mismatches": [], "non_file_refs": [], "boundary_violations": [],
                    "provenance_ok": False, "reasons": ["malformed_finding_record"],
                },
                "verifier_authorized": False,
                "cwe_valid": False,
                "cwe_deprecated": False,
                "cwe_mismatch": False,
                "severity_inflated": False,
                "observation_contradicts_claim": False,
                "has_conflicting_verdicts": False,
                "vex_justification": None,
                "ai_proposed_state": ai_proposed_state,
                "ai_override_blocked": bool(ai_norm_low in ("confirmed", "verified", "false positive", "false_positive")),
                "policy_failures": ["malformed_finding_record"],
                "warnings": [],
                "sarif_210_valid": False,
                "deterministic_gate_enforced": True,
            }

        proj_id = str(finding.get("project_id") or "").strip()
        run_id = str(finding.get("run_id") or "").strip()
        project_mismatch = bool(expected_project_id and proj_id and proj_id != str(expected_project_id).strip())
        if project_mismatch:
            policy_failures.append(f"project_association_mismatch:{_trunc(proj_id, 32)}_vs_{_trunc(expected_project_id, 32)}")
        run_mismatch = bool(expected_run_id and run_id and run_id != str(expected_run_id).strip())
        if run_mismatch:
            policy_failures.append(f"run_association_mismatch:{_trunc(run_id, 32)}_vs_{_trunc(expected_run_id, 32)}")

        # Check embedded verification_records for cross-project/cross-run contamination
        ver_recs = finding.get("verification_records")
        if ver_recs is not None:
            if not isinstance(ver_recs, list):
                policy_failures.append("malformed_verification_records_container")
            else:
                for vr in ver_recs:
                    if not isinstance(vr, dict):
                        policy_failures.append("malformed_verification_record_entry")
                        continue
                    vpid = str(vr.get("project_id") or "").strip()
                    vrid = str(vr.get("run_id") or "").strip()
                    if expected_project_id and vpid and vpid != str(expected_project_id).strip():
                        project_mismatch = True
                        policy_failures.append(f"verification_record_project_mismatch:{_trunc(vpid, 32)}")
                    if expected_run_id and vrid and vrid != str(expected_run_id).strip():
                        run_mismatch = True
                        policy_failures.append(f"verification_record_run_mismatch:{_trunc(vrid, 32)}")

        title = str(finding.get("title") or "").strip()
        sev = str(finding.get("severity") or "").strip().lower()
        cwe_raw = str(finding.get("cwe") or "").strip().upper()
        cwe = normalize_cwe_id(cwe_raw) if cwe_raw else ""
        obs = str(finding.get("observed_behavior") or finding.get("evidence_summary") or "").strip()
        orig_agent = str(finding.get("original_agent") or finding.get("discovered_by") or "").strip()
        verifier = str(finding.get("verifier_agent") or "").strip()

        reproduced, repro_valid = _parse_bool(finding.get("reproduced"), default=False)
        if not repro_valid:
            policy_failures.append("malformed_reproduced_boolean")
        preconditions_met, precond_valid = _parse_bool(finding.get("preconditions_met", True), default=False)
        if not precond_valid:
            policy_failures.append("malformed_preconditions_met_boolean")
        rev_interrupted_flag, _ = _parse_bool(finding.get("review_interrupted"), default=False)

        review_status = str(finding.get("review_status") or "").strip().lower()
        vex_just = str(finding.get("vex_justification") or "").strip().lower()

        raw_pv = finding.get("verification_verdicts")
        prior_verdicts: list[str] = []
        if raw_pv is not None:
            if not isinstance(raw_pv, list):
                policy_failures.append("malformed_verification_verdicts_container")
            else:
                for v in raw_pv:
                    if isinstance(v, (str, int)):
                        s = str(v).strip().upper()
                        if s:
                            prior_verdicts.append(s)
                    elif v is not None:
                        policy_failures.append("malformed_verification_verdict_entry")

        # Timestamp validation (reject negative/invalid timestamps or post-verification mutation)
        ts_invalid = False
        obs_ts, ok_obs_ts = _parse_timestamp_utc(finding.get("observed_at") or finding.get("timestamp"))
        ver_ts, ok_ver_ts = _parse_timestamp_utc(finding.get("verified_at"))
        upd_ts, ok_upd_ts = _parse_timestamp_utc(finding.get("updated_at"))
        if not (ok_obs_ts and ok_ver_ts and ok_upd_ts):
            ts_invalid = True
            policy_failures.append("invalid_evidence_timestamp")
        elif ver_ts is not None and upd_ts is not None and upd_ts > ver_ts + 1.0:
            ts_invalid = True
            policy_failures.append("finding_mutated_after_verification_timestamp")

        # 1. Canonical fingerprint & duplicate detection
        fp = compute_canonical_fingerprint(finding)
        fid_str = str(finding.get("finding_id") or "").strip() or fp
        is_duplicate = bool(seen_fingerprints is not None and fp in seen_fingerprints)
        if seen_fingerprints is not None:
            seen_fingerprints.add(fp)
        if is_duplicate:
            warnings.append("duplicate_canonical_finding")

        # 2. Artifact existence & in-toto SHA-256 digest verification + boundary checks
        prov = _verify_artifact_provenance(
            finding,
            expected_project_id=expected_project_id,
            expected_run_id=expected_run_id,
            allowed_artifact_root=allowed_artifact_root,
        )
        if not prov["provenance_ok"]:
            policy_failures.extend(prov["reasons"])

        # 3. Verifier identity & AG-12 independence
        ver_ok, ver_reasons = _is_authorized_independent_verifier(verifier, orig_agent)
        if not ver_ok:
            policy_failures.extend(ver_reasons)

        # 4. Observation-vs-claim contradiction detection (with differential baseline awareness!)
        is_diff_bypass = bool(obs and _DIFFERENTIAL_CONTROL_PASS_RE.search(obs) and not _EXPLICIT_REFUTATION_STRONG_RE.search(obs))
        obs_contradicts = bool(obs and CONTRADICTORY_REFUTATION_RE.search(obs) and not is_diff_bypass)
        has_conflicting_verdicts = bool(
            ("ACCEPTED" in prior_verdicts or "CONFIRMED" in prior_verdicts)
            and ("REJECTED" in prior_verdicts or "FALSE_POSITIVE" in prior_verdicts or "INCONCLUSIVE" in prior_verdicts)
        )
        if has_conflicting_verdicts:
            policy_failures.append("conflicting_historical_verdicts")

        # 5. MITRE CWE validity, deprecation check & word-boundary title/class alignment
        cwe_deprecated = bool(cwe and cwe in self.deprecated_cwes)
        cwe_valid = bool(
            cwe
            and CWE_EXACT_RE.fullmatch(cwe)
            and not cwe_deprecated
            and (not self.valid_cwes or cwe in self.valid_cwes)
        )
        cwe_mismatch = False
        if not cwe:
            policy_failures.append("missing_cwe_classification")
        elif cwe_deprecated:
            policy_failures.append(f"deprecated_cwe_classification:{cwe}")
        elif not cwe_valid:
            policy_failures.append(f"invalid_or_unknown_cwe:{_trunc(cwe_raw, 32)}")
        elif cwe in CWE_CLASS_KEYWORDS:
            combined_txt = f"{title} {obs}".lower()
            if not any(_kw_match(kw, combined_txt) for kw in CWE_CLASS_KEYWORDS[cwe]):
                other_match = [
                    oc for oc, kws in CWE_CLASS_KEYWORDS.items()
                    if oc != cwe and any(_kw_match(kw, title.lower()) for kw in kws)
                ]
                if other_match:
                    cwe_mismatch = True
                    policy_failures.append(f"cwe_title_mismatch:{cwe}_vs_{other_match[0]}")
                else:
                    warnings.append(f"weak_cwe_keyword_alignment:{cwe}")

        # 6. Severity sanity check (block HIGH/CRITICAL inflation on header/info-only observations)
        severity_inflated = False
        valid_severities = ("critical", "high", "medium", "low", "info", "informational")
        severity_valid = sev in valid_severities
        if sev in ("critical", "high") and HEADER_OR_INFO_ONLY_RE.search(f"{title} {obs}"):
            severity_inflated = True
            policy_failures.append(f"severity_inflated_for_header_or_info:{_trunc(sev, 24)}")
        if not severity_valid:
            policy_failures.append(f"invalid_severity:{_trunc(sev, 24) or 'empty'}")

        # 7. Evidence completeness score (0.0 .. 1.0)
        completeness_checks = [
            bool(title),
            bool(finding.get("endpoint") or finding.get("location")),
            bool(cwe and cwe_valid and not cwe_mismatch),
            bool(severity_valid and not severity_inflated),
            prov["provenance_ok"],
            ver_ok,
            len(obs) >= 20,
        ]
        completeness_score = round(sum(1 for c in completeness_checks if c) / len(completeness_checks), 3)

        # 8. Determine canonical 5-state classification deterministically (OPA fail-closed rules)
        explicit_fp = (
            review_status in ("false_positive", "rejected", "not_affected")
            or bool(finding.get("false_positive_reason"))
            or (vex_just in OPENVEX_JUSTIFICATIONS)
            or (not reproduced and obs_contradicts and ver_ok)
        )
        explicit_interrupted = (
            review_status in ("interrupted", "review_interrupted", "timeout", "aborted", "cancelled")
            or rev_interrupted_flag
        )
        explicit_policy_blocked = review_status in ("blocked", "out_of_scope", "policy_blocked")

        resolved_vex: str | None = None
        if explicit_interrupted:
            canonical_state = "Interrupted review"
        elif has_conflicting_verdicts:
            # Conflicting historical verdicts MUST resolve to Inconclusive before explicit_fp shortcuts!
            canonical_state = "Inconclusive"
        elif explicit_fp:
            canonical_state = "False positive"
            if vex_just in OPENVEX_JUSTIFICATIONS:
                resolved_vex = vex_just
            elif ver_ok or prov["provenance_ok"]:
                resolved_vex = "inline_mitigations_already_exist"
            else:
                resolved_vex = None
                warnings.append("false_positive_without_ag12_vex_justification")
        elif reproduced and obs_contradicts:
            policy_failures.append("observation_contradicts_confirmed_claim")
            canonical_state = "False positive" if ver_ok and prov["provenance_ok"] else "Inconclusive"
            if canonical_state == "False positive":
                resolved_vex = "inline_mitigations_already_exist"
        elif explicit_policy_blocked:
            canonical_state = "Unverified"
            warnings.append("policy_blocked_preserved_as_unverified")
        elif review_status == "inconclusive" or (ver_ok and not reproduced and not obs_contradicts and prov["has_artifacts"]):
            canonical_state = "Inconclusive"
        elif (
            reproduced
            and repro_valid
            and preconditions_met
            and precond_valid
            and prov["provenance_ok"]
            and ver_ok
            and cwe_valid
            and not cwe_deprecated
            and not cwe_mismatch
            and severity_valid
            and not severity_inflated
            and not project_mismatch
            and not run_mismatch
            and not ts_invalid
            and not obs_contradicts
            and not has_conflicting_verdicts
            and len(obs) >= 20
        ):
            canonical_state = "Confirmed"
        else:
            if (
                not ver_ok
                or not prov["has_artifacts"]
                or prov["missing_files"]
                or prov["hash_mismatches"]
                or prov["non_file_refs"]
                or prov["boundary_violations"]
            ):
                canonical_state = "Unverified"
            else:
                canonical_state = "Inconclusive"

        # 9. Fail-closed AI-override enforcement (case-insensitive; blocks unauthorized promotions AND suppressions!)
        ai_override_blocked = False
        if ai_norm_low:
            if ai_norm_low in ("confirmed", "verified") and canonical_state != "Confirmed":
                ai_override_blocked = True
                policy_failures.append(f"ai_promotion_to_confirmed_blocked_by_deterministic_gate(resolved={canonical_state})")
            elif ai_norm_low in ("false positive", "false_positive", "rejected") and canonical_state == "Confirmed":
                ai_override_blocked = True
                policy_failures.append("ai_suppression_of_confirmed_finding_blocked_by_deterministic_gate")

        # 10. Emit & validate SARIF 2.1.0 fragment
        sarif_level = "error" if sev in ("critical", "high") else ("warning" if sev == "medium" else "note")
        sarif_fragment = {
            "ruleId": cwe if cwe_valid else "STRIX-UNCLASSIFIED",
            "level": sarif_level if canonical_state == "Confirmed" else "note",
            "message": {"text": f"[{canonical_state}] {title or 'Untitled finding'}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": str(finding.get("endpoint") or finding.get("location") or "unknown")},
                    }
                }
            ],
            "partialFingerprints": {"primaryLocationLineHash": fp},
            "properties": {
                "canonical_state": canonical_state,
                "evidence_completeness": completeness_score,
                "vex_justification": resolved_vex,
            },
        }
        sarif_check = validate_sarif_210_fragment(sarif_fragment)

        return {
            "finding_id": fid_str,
            "canonical_state": canonical_state,
            "fingerprint": fp,
            "is_duplicate": is_duplicate,
            "evidence_completeness_score": completeness_score,
            "provenance": prov,
            "verifier_authorized": ver_ok,
            "cwe_valid": cwe_valid,
            "cwe_deprecated": cwe_deprecated,
            "cwe_mismatch": cwe_mismatch,
            "severity_inflated": severity_inflated,
            "observation_contradicts_claim": obs_contradicts,
            "has_conflicting_verdicts": has_conflicting_verdicts,
            "vex_justification": resolved_vex,
            "ai_proposed_state": ai_proposed_state,
            "ai_override_blocked": ai_override_blocked,
            "policy_failures": sorted(set(policy_failures)),
            "warnings": sorted(set(warnings)),
            "sarif_210_valid": sarif_check["valid"],
            "deterministic_gate_enforced": True,
        }
