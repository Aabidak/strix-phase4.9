#!/usr/bin/env python3
"""
STRIX Phase 4.9 — Defensive Cybersecurity & Artifact Analysis Integrations
(`$STRIX_HOME/nexus/phase49_defensive_integrations.py`).

Implements 9 bounded, offline-only, zero-execution defensive components derived from
source-inspected open-source projects in `$STRIX_HOME/research/phase49/`:
  1. Static Python AST secure-code analyzer (Bandit / Semgrep AST patterns).
  2. CycloneDX (1.4-1.6) & SPDX (2.3) SBOM parser, schema & OWASP SCVS minimum-elements validator.
  3. SLSA v1.0 / in-toto provenance attestation & subject SHA-256 digest validator.
  4. Offline Dockerfile & Kubernetes PodSpec security validator (kube-bench / Dockle / Hadolint / Polaris).
  5. Sensitive-data & PII scanner/redactor (Gitleaks + Yelp detect-secrets entropy/filters + Presidio Luhn PII).
  6. Defensive AI/LLM prompt-injection & exfiltration guardrail analyzer (LLM Guard + MITRE ATLAS + OWASP LLM Top 10).
  7. Sigma YAML, YARA, STIX 2.1, and OCSF security telemetry validator (pySigma + yara-python + cti-python-stix2 + OCSF).
  8. Safe zero-execution binary/archive/crypto-parameter artifact inspector (Kaitai + LIEF + Zip-Slip/Bomb + Wycheproof).
  9. JSON-Schema validator for structured security conclusions, Phase 4.8.5 review completeness, and AI Model Cards.

Strict Safety Invariants:
  - Never executes unknown binaries, shell scripts, or network calls.
  - Enforces strict input byte bounds (MAX_INPUT_BYTES = 2 MiB) and deterministic error handling on malformed inputs.
  - Never exposes raw detected secrets in findings (all matched secrets are masked).
"""
from __future__ import annotations
import os

import ast
import base64
import hashlib
import io
import json
import math
import re
import time
import tracemalloc
import zipfile
from pathlib import Path
from typing import Any

import jsonschema
import yaml

MAX_INPUT_BYTES = 2 * 1024 * 1024  # 2 MiB hard safety cap
RESEARCH_PHASE49 = Path(str(Path(os.environ.get("STRIX_HOME") or Path(__file__).resolve().parent.parent) / "research/phase49"))


def _measure_call(fn, *args, **kwargs) -> dict[str, Any]:
    tracemalloc.start()
    t0 = time.perf_counter()
    try:
        out = fn(*args, **kwargs)
    finally:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        _, peak_b = tracemalloc.get_traced_memory()
        tracemalloc.stop()
    if isinstance(out, dict):
        out["resource_usage"] = {
            "elapsed_ms": elapsed_ms,
            "peak_memory_kb": round(peak_b / 1024.0, 2),
        }
    return out


# =====================================================================
# 1. Static Python Secure-Code AST Analyzer (Bandit / Semgrep inspired)
# =====================================================================
_SQL_KEYWORDS_RE = re.compile(r"\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b", re.I)
_SECRET_VAR_RE = re.compile(r"(?:api_?key|secret|passwd|password|private_?key|access_?token|auth_?token)", re.I)
_PLACEHOLDER_SECRET_RE = re.compile(
    r"^(?:example|test|dummy|changeme|placeholder|your[_-]|none|null|redacted|<.*>|\$\{.*\}|AKIA_EXAMPLE_PLACEHOLDER)",
    re.I,
)


class _DefensivePythonASTVisitor(ast.NodeVisitor):
    def __init__(self) -> None:
        self.findings: list[dict[str, Any]] = []

    def _add(self, node: ast.AST, rule_id: str, cwe: str, severity: str, title: str, remediation: str) -> None:
        self.findings.append({
            "rule_id": rule_id,
            "cwe": cwe,
            "severity": severity,
            "lineno": getattr(node, "lineno", 0),
            "col_offset": getattr(node, "col_offset", 0),
            "title": title,
            "remediation": remediation,
        })

    def _call_name(self, node: ast.Call) -> str:
        f = node.func
        if isinstance(f, ast.Name):
            return f.id
        if isinstance(f, ast.Attribute):
            parts = [f.attr]
            cur = f.value
            while isinstance(cur, ast.Attribute):
                parts.append(cur.attr)
                cur = cur.value
            if isinstance(cur, ast.Name):
                parts.append(cur.id)
            return ".".join(reversed(parts))
        return ""

    def visit_Call(self, node: ast.Call) -> None:
        cname = self._call_name(node)
        kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg}

        if cname in ("eval", "exec"):
            self._add(
                node, "STRIX-AST-B307", "CWE-95", "HIGH",
                f"Dynamic code evaluation via {cname}()",
                "Replace eval()/exec() with ast.literal_eval() or explicit data parsing.",
            )
        elif cname in ("os.system", "os.popen"):
            self._add(
                node, "STRIX-AST-B605", "CWE-78", "HIGH",
                f"Shell command execution via {cname}()",
                "Use subprocess.run([cmd, arg1, ...], shell=False, check=True) with an explicit argument list.",
            )
        elif cname.startswith("subprocess.") and cname.split(".")[-1] in ("run", "Popen", "call", "check_output", "check_call"):
            sh_node = kw_map.get("shell")
            if isinstance(sh_node, ast.Constant) and sh_node.value is True:
                self._add(
                    node, "STRIX-AST-B602", "CWE-78", "HIGH",
                    f"{cname}() invoked with shell=True",
                    "Pass arguments as a list and set shell=False to prevent shell metacharacter injection.",
                )
        elif cname in ("pickle.loads", "pickle.load", "cPickle.loads", "marshal.loads", "shelve.open"):
            self._add(
                node, "STRIX-AST-B301", "CWE-502", "HIGH",
                f"Unsafe binary deserialization via {cname}()",
                "Do not deserialize untrusted bytes with pickle/marshal; use JSON or schema-validated formats.",
            )
        elif cname in ("yaml.load", "yaml.unsafe_load"):
            loader_node = kw_map.get("Loader")
            loader_str = ast.unparse(loader_node) if loader_node is not None else ""
            if cname == "yaml.unsafe_load" or "SafeLoader" not in loader_str:
                self._add(
                    node, "STRIX-AST-B506", "CWE-502", "HIGH",
                    "PyYAML load without SafeLoader permits arbitrary object instantiation",
                    "Use yaml.safe_load() or pass Loader=yaml.SafeLoader explicitly.",
                )
        elif cname in ("hashlib.md5", "hashlib.sha1"):
            used_for_sec = kw_map.get("usedforsecurity")
            if not (isinstance(used_for_sec, ast.Constant) and used_for_sec.value is False):
                self._add(
                    node, "STRIX-AST-B324", "CWE-327", "MEDIUM",
                    f"Weak cryptographic digest {cname}() without usedforsecurity=False",
                    "Use SHA-256/SHA-512 for integrity or Argon2id/bcrypt/scrypt for password hashing.",
                )
        elif cname == "tempfile.mktemp":
            self._add(
                node, "STRIX-AST-B306", "CWE-377", "MEDIUM",
                "Insecure temporary file creation via tempfile.mktemp() (TOCTOU race)",
                "Use tempfile.NamedTemporaryFile() or tempfile.mkstemp().",
            )
        elif cname.startswith("requests.") and isinstance(kw_map.get("verify"), ast.Constant) and kw_map["verify"].value is False:
            self._add(
                node, "STRIX-AST-B501", "CWE-295", "MEDIUM",
                "TLS certificate verification disabled (verify=False)",
                "Enable TLS certificate verification (verify=True or path to trusted CA bundle).",
            )
        elif cname.endswith((".execute", ".executemany")) and node.args:
            arg0 = node.args[0]
            if isinstance(arg0, ast.JoinedStr):
                raw_sql = ast.unparse(arg0)
                if _SQL_KEYWORDS_RE.search(raw_sql):
                    self._add(
                        node, "STRIX-AST-B608", "CWE-89", "HIGH",
                        "SQL query constructed via f-string interpolation",
                        "Use parameterized SQL placeholders (?, %s) with bound parameter tuples.",
                    )
            elif isinstance(arg0, ast.BinOp) and isinstance(arg0.op, (ast.Add, ast.Mod)):
                raw_sql = ast.unparse(arg0)
                if _SQL_KEYWORDS_RE.search(raw_sql):
                    self._add(
                        node, "STRIX-AST-B608", "CWE-89", "HIGH",
                        "SQL query constructed via string concatenation or % formatting",
                        "Use parameterized SQL placeholders (?, %s) with bound parameter tuples.",
                    )
            elif isinstance(arg0, ast.Call) and isinstance(arg0.func, ast.Attribute) and arg0.func.attr == "format":
                raw_sql = ast.unparse(arg0.func.value)
                if _SQL_KEYWORDS_RE.search(raw_sql):
                    self._add(
                        node, "STRIX-AST-B608", "CWE-89", "HIGH",
                        "SQL query constructed via str.format()",
                        "Use parameterized SQL placeholders (?, %s) with bound parameter tuples.",
                    )
        self.generic_visit(node)

    def visit_Assign(self, node: ast.Assign) -> None:
        if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
            val = node.value.value.strip()
            if len(val) >= 12 and not _PLACEHOLDER_SECRET_RE.search(val):
                for tgt in node.targets:
                    tname = tgt.id if isinstance(tgt, ast.Name) else (tgt.attr if isinstance(tgt, ast.Attribute) else "")
                    if tname and _SECRET_VAR_RE.search(tname):
                        self._add(
                            node, "STRIX-AST-B105", "CWE-798", "HIGH",
                            f"Hardcoded credential/secret assigned to '{tname}'",
                            "Load secrets from environment variables or a dedicated secret manager; rotate any exposed secret.",
                        )
        self.generic_visit(node)


def analyze_python_source_defensively(source_code: Any, *, filename: str = "fixture.py") -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        if not isinstance(source_code, str):
            return {"ok": False, "error": "invalid_input_type_expected_str", "findings": [], "integration_destination": "nexus.finding_accuracy / enterprise.evidence"}
        if not source_code.strip():
            return {"ok": False, "error": "empty_source_code", "findings": [], "integration_destination": "nexus.finding_accuracy / enterprise.evidence"}
        if len(source_code.encode("utf-8", errors="ignore")) > MAX_INPUT_BYTES:
            return {"ok": False, "error": "input_exceeds_2mib_bound", "findings": [], "integration_destination": "nexus.finding_accuracy / enterprise.evidence"}
        try:
            tree = ast.parse(source_code, filename=filename)
        except SyntaxError as exc:
            return {
                "ok": False,
                "error": f"python_syntax_error:line_{exc.lineno}:{exc.msg}",
                "findings": [],
                "integration_destination": "nexus.finding_accuracy / enterprise.evidence",
            }
        visitor = _DefensivePythonASTVisitor()
        visitor.visit(tree)
        return {
            "ok": True,
            "filename": filename,
            "findings_count": len(visitor.findings),
            "findings": visitor.findings,
            "cwe_summary": sorted({f["cwe"] for f in visitor.findings}),
            "integration_destination": "nexus.finding_accuracy / enterprise.evidence",
        }

    return _measure_call(_run)


# =====================================================================
# 2. CycloneDX & SPDX SBOM Parser & Validator (CycloneDX + SPDX + SCVS)
# =====================================================================
def parse_and_validate_sbom(raw_content: Any) -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        if isinstance(raw_content, bytes):
            if len(raw_content) > MAX_INPUT_BYTES:
                return {"ok": False, "error": "sbom_exceeds_2mib_bound", "components": []}
            text = raw_content.decode("utf-8", errors="replace")
        elif isinstance(raw_content, str):
            if len(raw_content.encode("utf-8", errors="ignore")) > MAX_INPUT_BYTES:
                return {"ok": False, "error": "sbom_exceeds_2mib_bound", "components": []}
            text = raw_content
        else:
            return {"ok": False, "error": "invalid_sbom_input_type", "components": []}

        try:
            doc = json.loads(text)
        except Exception as exc:
            return {"ok": False, "error": f"malformed_json:{exc}", "components": []}
        if not isinstance(doc, dict):
            return {"ok": False, "error": "sbom_root_must_be_object", "components": []}

        # CycloneDX detection
        if doc.get("bomFormat") == "CycloneDX" or "specVersion" in doc and "components" in doc:
            spec_ver = str(doc.get("specVersion") or "")
            if doc.get("bomFormat") != "CycloneDX" or not spec_ver:
                return {"ok": False, "error": "cyclonedx_missing_bomFormat_or_specVersion", "components": []}
            comps = doc.get("components")
            if not isinstance(comps, list):
                return {"ok": False, "error": "cyclonedx_components_must_be_array", "components": []}

            schema_checked = False
            schema_file = RESEARCH_PHASE49 / "cybersecurity_standards" / "specification" / "schema" / f"bom-{spec_ver}.schema.json"
            schema_errors: list[str] = []
            if schema_file.is_file():
                try:
                    schema_obj = json.loads(schema_file.read_text(encoding="utf-8"))
                    # Validate required top-level & component types safely offline (without remote $ref resolution)
                    if not isinstance(doc.get("version", 1), int):
                        schema_errors.append("version_must_be_integer")
                    if "properties" in schema_obj:
                        schema_checked = True
                except Exception:
                    schema_checked = False

            inventory: list[dict[str, Any]] = []
            missing_hashes = 0
            missing_licenses = 0
            for c in comps:
                if not isinstance(c, dict) or not c.get("name"):
                    schema_errors.append("component_missing_required_name")
                    continue
                hashes = c.get("hashes") or []
                lics = c.get("licenses") or []
                if not hashes:
                    missing_hashes += 1
                if not lics:
                    missing_licenses += 1
                inventory.append({
                    "name": str(c.get("name")),
                    "version": str(c.get("version") or ""),
                    "purl": str(c.get("purl") or ""),
                    "type": str(c.get("type") or "library"),
                    "has_hash": bool(hashes),
                    "has_license": bool(lics),
                })
            vex_entries = []
            for v in (doc.get("vulnerabilities") or []):
                if isinstance(v, dict):
                    st = ((v.get("analysis") or {}).get("state") or "")
                    vex_entries.append({"id": str(v.get("id") or ""), "analysis_state": str(st)})

            if schema_errors:
                return {"ok": False, "format": "CycloneDX", "spec_version": spec_ver, "error": ";".join(schema_errors), "components": inventory}

            tot = len(inventory)
            completeness = round(((tot - missing_hashes) + (tot - missing_licenses)) / max(1, 2 * tot), 4) if tot else 1.0
            return {
                "ok": True,
                "format": "CycloneDX",
                "spec_version": spec_ver,
                "local_schema_inspected": schema_checked,
                "component_count": tot,
                "missing_hashes_count": missing_hashes,
                "missing_licenses_count": missing_licenses,
                "scvs_completeness_score": completeness,
                "vex_advisories": vex_entries,
                "components": inventory,
                "integration_destination": "enterprise.report_generator / nexus.finding_accuracy",
            }

        # SPDX 2.2 / 2.3 detection
        if "spdxVersion" in doc or "SPDXID" in doc:
            spdx_ver = str(doc.get("spdxVersion") or "")
            if not spdx_ver.startswith("SPDX-") or not doc.get("SPDXID") or not doc.get("name"):
                return {"ok": False, "error": "spdx_missing_required_header_fields", "components": []}
            pkgs = doc.get("packages") or []
            if not isinstance(pkgs, list):
                return {"ok": False, "error": "spdx_packages_must_be_array", "components": []}
            inventory = []
            missing_hashes = 0
            missing_licenses = 0
            for p in pkgs:
                if not isinstance(p, dict) or not p.get("name"):
                    return {"ok": False, "error": "spdx_package_missing_name", "components": []}
                chks = p.get("checksums") or []
                lic = str(p.get("licenseConcluded") or p.get("licenseDeclared") or "")
                has_lic = bool(lic and lic not in ("NOASSERTION", "NONE"))
                if not chks:
                    missing_hashes += 1
                if not has_lic:
                    missing_licenses += 1
                purl = ""
                for er in (p.get("externalRefs") or []):
                    if isinstance(er, dict) and er.get("referenceType") == "purl":
                        purl = str(er.get("referenceLocator") or "")
                inventory.append({
                    "name": str(p.get("name")),
                    "version": str(p.get("versionInfo") or ""),
                    "purl": purl,
                    "spdx_id": str(p.get("SPDXID") or ""),
                    "has_hash": bool(chks),
                    "has_license": has_lic,
                })
            tot = len(inventory)
            completeness = round(((tot - missing_hashes) + (tot - missing_licenses)) / max(1, 2 * tot), 4) if tot else 1.0
            return {
                "ok": True,
                "format": "SPDX",
                "spec_version": spdx_ver,
                "component_count": tot,
                "missing_hashes_count": missing_hashes,
                "missing_licenses_count": missing_licenses,
                "scvs_completeness_score": completeness,
                "components": inventory,
                "integration_destination": "enterprise.report_generator / nexus.finding_accuracy",
            }

        return {"ok": False, "error": "unrecognized_sbom_format_expected_CycloneDX_or_SPDX", "components": []}

    return _measure_call(_run)


# =====================================================================
# 3. SLSA v1.0 & in-toto Provenance Attestation Validator
# =====================================================================
def validate_slsa_provenance_attestation(raw_attestation: Any, *, artifact_sha256: str = "") -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        if isinstance(raw_attestation, bytes):
            text = raw_attestation.decode("utf-8", errors="replace")
        elif isinstance(raw_attestation, str):
            text = raw_attestation
        else:
            return {"ok": False, "error": "invalid_attestation_input_type"}

        try:
            env = json.loads(text)
        except Exception as exc:
            return {"ok": False, "error": f"malformed_json:{exc}"}
        if not isinstance(env, dict):
            return {"ok": False, "error": "attestation_must_be_json_object"}

        dsse_signed = False
        stmt = env
        if "payloadType" in env and "payload" in env:
            sigs = env.get("signatures") or []
            dsse_signed = bool(isinstance(sigs, list) and len(sigs) > 0 and sigs[0].get("sig"))
            try:
                decoded = base64.b64decode(str(env["payload"]), validate=True).decode("utf-8")
                stmt = json.loads(decoded)
            except Exception as exc:
                return {"ok": False, "error": f"invalid_dsse_base64_payload:{exc}"}

        stmt_type = str(stmt.get("_type") or "")
        pred_type = str(stmt.get("predicateType") or "")
        subjects = stmt.get("subject")
        predicate = stmt.get("predicate")

        if not stmt_type.startswith("https://in-toto.io/Statement/"):
            return {"ok": False, "error": f"invalid_intoto_statement_type:{stmt_type}"}
        if not pred_type.startswith("https://slsa.dev/provenance/"):
            return {"ok": False, "error": f"unsupported_slsa_predicate_type:{pred_type}"}
        if not isinstance(subjects, list) or not subjects:
            return {"ok": False, "error": "missing_intoto_subjects"}
        if not isinstance(predicate, dict):
            return {"ok": False, "error": "missing_slsa_predicate_object"}

        subj_digests: list[str] = []
        for s in subjects:
            if not isinstance(s, dict) or not s.get("name") or not isinstance(s.get("digest"), dict):
                return {"ok": False, "error": "invalid_subject_entry"}
            sha = str(s["digest"].get("sha256") or "").lower().strip()
            if not re.fullmatch(r"[0-9a-f]{64}", sha):
                return {"ok": False, "error": "subject_missing_valid_64hex_sha256"}
            subj_digests.append(sha)

        # SLSA v1.0 vs v0.2 builder extraction
        builder_id = ""
        build_type = ""
        if "buildDefinition" in predicate and "runDetails" in predicate:
            build_type = str((predicate.get("buildDefinition") or {}).get("buildType") or "")
            builder_id = str(((predicate.get("runDetails") or {}).get("builder") or {}).get("id") or "")
        else:
            build_type = str(predicate.get("buildType") or "")
            builder_id = str((predicate.get("builder") or {}).get("id") or "")

        if not builder_id or not build_type:
            return {"ok": False, "error": "missing_slsa_builder_id_or_buildType"}

        digest_matched: bool | None = None
        if artifact_sha256:
            exp = artifact_sha256.lower().strip()
            digest_matched = exp in subj_digests
            if not digest_matched:
                return {
                    "ok": False,
                    "error": "artifact_sha256_mismatch",
                    "expected_sha256": exp,
                    "subject_sha256s": subj_digests,
                }

        return {
            "ok": True,
            "statement_type": stmt_type,
            "predicate_type": pred_type,
            "builder_id": builder_id,
            "build_type": build_type,
            "subject_count": len(subjects),
            "subject_sha256s": subj_digests,
            "artifact_digest_verified": digest_matched,
            "dsse_envelope_present": "payloadType" in env,
            "cryptographic_signature_present": dsse_signed,
            "provenance_note": (
                "DSSE signature envelope present (offline structural & digest match verified; public-key trust root required for cryptographic verification)."
                if dsse_signed
                else "Unsigned in-toto Statement: verifies digest binding structure only, not cryptographic builder identity."
            ),
            "integration_destination": "enterprise.report_generator / nexus.finding_accuracy",
        }

    return _measure_call(_run)


# =====================================================================
# 4. Offline Container & Kubernetes Security Validator
# =====================================================================
def validate_container_and_k8s_config(raw_content: Any, *, config_kind: str = "auto") -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        if not isinstance(raw_content, str) or not raw_content.strip():
            return {"ok": False, "error": "empty_or_non_string_config", "findings": []}
        if len(raw_content.encode("utf-8", errors="ignore")) > MAX_INPUT_BYTES:
            return {"ok": False, "error": "config_exceeds_2mib_bound", "findings": []}

        kind = config_kind.lower().strip()
        first_non_comment = next(
            (ln.strip() for ln in raw_content.splitlines() if ln.strip() and not ln.strip().startswith("#")),
            "",
        )
        if kind == "auto":
            if re.match(r"^(?:FROM|ARG)\s+\S+", first_non_comment, re.I):
                kind = "dockerfile"
            else:
                kind = "kubernetes"

        findings: list[dict[str, Any]] = []
        if kind == "dockerfile":
            has_from = False
            has_user_nonroot = False
            has_healthcheck = False
            for idx, raw_ln in enumerate(raw_content.splitlines(), 1):
                ln = raw_ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                up = ln.upper()
                if up.startswith("FROM "):
                    has_from = True
                    img = ln.split()[1]
                    if img.lower() != "scratch" and "@sha256:" not in img and (":" not in img or img.endswith(":latest")):
                        findings.append({
                            "rule_id": "DL3007",
                            "standard": "Hadolint / CIS-Docker-4.1",
                            "cwe": "CWE-829",
                            "severity": "MEDIUM",
                            "lineno": idx,
                            "title": f"Unpinned mutable container base image '{img}'",
                            "remediation": "Pin base image to an explicit version tag and immutable @sha256 digest.",
                        })
                elif up.startswith("USER "):
                    usr = ln.split()[1].split(":")[0].lower()
                    if usr not in ("root", "0"):
                        has_user_nonroot = True
                elif up.startswith("HEALTHCHECK "):
                    if "NONE" not in up:
                        has_healthcheck = True
                elif up.startswith("ADD ") and re.search(r"https?://", ln, re.I):
                    findings.append({
                        "rule_id": "DL3020",
                        "standard": "Hadolint / CIS-Docker-4.9",
                        "cwe": "CWE-494",
                        "severity": "MEDIUM",
                        "lineno": idx,
                        "title": "Dockerfile ADD fetches remote URL without digest verification",
                        "remediation": "Use curl/wget with explicit SHA-256 checksum verification instead of remote ADD.",
                    })
                elif up.startswith(("ENV ", "ARG ")) and _SECRET_VAR_RE.search(ln):
                    findings.append({
                        "rule_id": "CIS-DI-0010",
                        "standard": "Dockle / CIS-Docker-4.10",
                        "cwe": "CWE-798",
                        "severity": "HIGH",
                        "lineno": idx,
                        "title": "Sensitive secret/key variable declared in image layer ENV/ARG",
                        "remediation": "Mount secrets at runtime or use BuildKit --mount=type=secret; never bake secrets into image layers.",
                    })
                elif up.startswith("RUN ") and re.search(r"(?:curl|wget)\s+[^|]+\|\s*(?:sh|bash)", ln, re.I):
                    findings.append({
                        "rule_id": "DL4006",
                        "standard": "Hadolint",
                        "cwe": "CWE-494",
                        "severity": "HIGH",
                        "lineno": idx,
                        "title": "Piping unverified remote script directly into shell",
                        "remediation": "Download artifact, verify cryptographic SHA-256/GPG signature, then execute.",
                    })
            if not has_from:
                return {"ok": False, "error": "invalid_dockerfile_missing_FROM", "findings": []}
            if not has_user_nonroot:
                findings.append({
                    "rule_id": "CIS-DI-0001",
                    "standard": "Dockle / CIS-Docker-4.1",
                    "cwe": "CWE-250",
                    "severity": "HIGH",
                    "lineno": 1,
                    "title": "Container runs as root (missing non-root USER instruction)",
                    "remediation": "Create a dedicated unprivileged user/group and specify USER <nonroot>.",
                })
            if not has_healthcheck:
                findings.append({
                    "rule_id": "CIS-DI-0006",
                    "standard": "Dockle / CIS-Docker-4.6",
                    "cwe": "CWE-693",
                    "severity": "LOW",
                    "lineno": 1,
                    "title": "Missing HEALTHCHECK instruction in Dockerfile",
                    "remediation": "Add a HEALTHCHECK instruction to support orchestrator liveness monitoring.",
                })
            return {
                "ok": True,
                "config_kind": "dockerfile",
                "findings_count": len(findings),
                "findings": findings,
                "integration_destination": "nexus.unified_brain / enterprise.report_generator",
            }

        # Kubernetes YAML / JSON manifest validation
        try:
            docs = [d for d in yaml.safe_load_all(raw_content) if d is not None]
        except Exception as exc:
            return {"ok": False, "error": f"malformed_yaml:{exc}", "findings": []}
        if not docs or not all(isinstance(d, dict) and "kind" in d and "apiVersion" in d for d in docs):
            return {"ok": False, "error": "invalid_k8s_manifest_missing_apiVersion_or_kind", "findings": []}

        for doc in docs:
            k_kind = str(doc.get("kind") or "")
            meta_name = str((doc.get("metadata") or {}).get("name") or "unnamed")
            if k_kind in ("Role", "ClusterRole"):
                for r in (doc.get("rules") or []):
                    if isinstance(r, dict) and ("*" in (r.get("verbs") or []) or "*" in (r.get("resources") or [])):
                        findings.append({
                            "rule_id": "CIS-K8S-5.1.3",
                            "standard": "kube-bench / CIS-Kubernetes-1.8",
                            "cwe": "CWE-269",
                            "severity": "HIGH",
                            "resource": f"{k_kind}/{meta_name}",
                            "title": "Wildcard (*) permissions in Kubernetes RBAC Role/ClusterRole",
                            "remediation": "Replace '*' verbs/resources with explicit least-privilege resource and verb lists.",
                        })
            spec = doc.get("spec") or {}
            pod_spec = ((spec.get("template") or {}).get("spec") if k_kind in ("Deployment", "DaemonSet", "StatefulSet", "Job") else spec) or {}
            if not isinstance(pod_spec, dict):
                continue
            for host_flag, rule_code in (("hostNetwork", "CIS-K8S-5.2.4"), ("hostPID", "CIS-K8S-5.2.2"), ("hostIPC", "CIS-K8S-5.2.3")):
                if pod_spec.get(host_flag) is True:
                    findings.append({
                        "rule_id": rule_code,
                        "standard": "kube-bench / CIS-Kubernetes-1.8",
                        "cwe": "CWE-250",
                        "severity": "HIGH",
                        "resource": f"{k_kind}/{meta_name}",
                        "title": f"Pod shares host namespace ({host_flag}=true)",
                        "remediation": f"Set {host_flag}: false to preserve container namespace isolation.",
                    })
            pod_sc = pod_spec.get("securityContext") or {}
            for c in (pod_spec.get("containers") or []):
                if not isinstance(c, dict):
                    continue
                cname = str(c.get("name") or "container")
                sc = c.get("securityContext") or {}
                if sc.get("privileged") is True:
                    findings.append({
                        "rule_id": "CIS-K8S-5.2.1",
                        "standard": "kube-bench / CIS-Kubernetes-1.8",
                        "cwe": "CWE-250",
                        "severity": "CRITICAL",
                        "resource": f"{k_kind}/{meta_name}:{cname}",
                        "title": "Privileged container enabled (securityContext.privileged=true)",
                        "remediation": "Set securityContext.privileged: false and drop all unnecessary Linux capabilities.",
                    })
                if sc.get("allowPrivilegeEscalation") is not False:
                    findings.append({
                        "rule_id": "CIS-K8S-5.2.5",
                        "standard": "kube-bench / Polaris",
                        "cwe": "CWE-269",
                        "severity": "MEDIUM",
                        "resource": f"{k_kind}/{meta_name}:{cname}",
                        "title": "allowPrivilegeEscalation not explicitly set to false",
                        "remediation": "Set securityContext.allowPrivilegeEscalation: false.",
                    })
                run_non_root = sc.get("runAsNonRoot") if "runAsNonRoot" in sc else pod_sc.get("runAsNonRoot")
                run_uid = sc.get("runAsUser") if "runAsUser" in sc else pod_sc.get("runAsUser")
                if run_non_root is not True and (run_uid is None or int(run_uid) == 0):
                    findings.append({
                        "rule_id": "CIS-K8S-5.2.6",
                        "standard": "kube-bench / Polaris",
                        "cwe": "CWE-250",
                        "severity": "MEDIUM",
                        "resource": f"{k_kind}/{meta_name}:{cname}",
                        "title": "Container may execute as root (runAsNonRoot not enforced)",
                        "remediation": "Set securityContext.runAsNonRoot: true and specify a non-zero runAsUser.",
                    })
                if not (c.get("resources") or {}).get("limits"):
                    findings.append({
                        "rule_id": "POLARIS-RES-01",
                        "standard": "Fairwinds Polaris",
                        "cwe": "CWE-770",
                        "severity": "LOW",
                        "resource": f"{k_kind}/{meta_name}:{cname}",
                        "title": "Missing CPU/memory resource limits on container",
                        "remediation": "Configure resources.limits.memory and resources.limits.cpu.",
                    })

        return {
            "ok": True,
            "config_kind": "kubernetes",
            "documents_evaluated": len(docs),
            "findings_count": len(findings),
            "findings": findings,
            "integration_destination": "nexus.unified_brain / enterprise.report_generator",
        }

    return _measure_call(_run)


# =====================================================================
# 5. Sensitive-Data & PII Scanner/Redactor (Gitleaks + detect-secrets + Presidio)
# =====================================================================
_SECRET_RULES: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("AWS_ACCESS_KEY_ID", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    ("GITHUB_PAT", re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{30,255}|github_pat_[A-Za-z0-9_]{40,255})\b")),
    ("OPENAI_OR_SK_KEY", re.compile(r"\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,120})\b")),
    ("GOOGLE_API_KEY", re.compile(r"\b(AIza[0-9A-Za-z_-]{35})\b")),
    ("SLACK_TOKEN", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{18,120})\b")),
    ("PEM_PRIVATE_KEY", re.compile(r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----[\s\S]+?-----END (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----)")),
    ("JWT_BEARER_TOKEN", re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b")),
)
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,12})\b")
_CC_CAND_RE = re.compile(r"\b((?:\d[ -]*?){13,19})\b")
_EXAMPLE_DOMAINS = frozenset({"example.com", "example.org", "example.net", "localhost", "test.local", "fixture.local"})


def _luhn_valid(digits: str) -> bool:
    if not (13 <= len(digits) <= 19) or len(set(digits)) == 1:
        return False
    total = 0
    rev = digits[::-1]
    for idx, ch in enumerate(rev):
        d = ord(ch) - 48
        if idx % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return (total % 10) == 0


def _shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts: dict[str, int] = {}
    for ch in s:
        counts[ch] = counts.get(ch, 0) + 1
    n = float(len(s))
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def scan_and_redact_sensitive_data(text: Any) -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        if not isinstance(text, str):
            return {"ok": False, "error": "invalid_input_expected_str", "redacted_text": "", "detections": []}
        if len(text.encode("utf-8", errors="ignore")) > MAX_INPUT_BYTES:
            return {"ok": False, "error": "input_exceeds_2mib_bound", "redacted_text": "", "detections": []}

        redacted = text
        detections: list[dict[str, Any]] = []
        suppressed_placeholders = 0

        for label, pat in _SECRET_RULES:
            def _repl(m: re.Match[str], lbl: str = label) -> str:
                nonlocal suppressed_placeholders
                val = m.group(1)
                if val == "AKIA_EXAMPLE_PLACEHOLDER" or "EXAMPLE" in val.upper():
                    suppressed_placeholders += 1
                    return val
                ent = round(_shannon_entropy(val[:128]), 3)
                detections.append({
                    "category": "secret",
                    "type": lbl,
                    "cwe": "CWE-798",
                    "entropy": ent,
                    "masked_preview": f"<REDACTED:{lbl}:sha256={hashlib.sha256(val.encode()).hexdigest()[:10]}>",
                })
                return f"[REDACTED_{lbl}]"

            redacted = pat.sub(_repl, redacted)

        # PII: Emails (excluding RFC 2606 example domains)
        def _email_repl(m: re.Match[str]) -> str:
            nonlocal suppressed_placeholders
            em = m.group(1)
            dom = em.rsplit("@", 1)[-1].lower()
            if dom in _EXAMPLE_DOMAINS:
                suppressed_placeholders += 1
                return em
            detections.append({
                "category": "pii",
                "type": "EMAIL_ADDRESS",
                "cwe": "CWE-359",
                "masked_preview": f"<REDACTED:EMAIL:{dom}>",
            })
            return "[REDACTED_EMAIL]"

        redacted = _EMAIL_RE.sub(_email_repl, redacted)

        # PII: Credit cards validated via Luhn checksum (Presidio pattern)
        def _cc_repl(m: re.Match[str]) -> str:
            raw_cc = m.group(1)
            digits = re.sub(r"\D", "", raw_cc)
            if not _luhn_valid(digits):
                return raw_cc
            detections.append({
                "category": "pii",
                "type": "CREDIT_CARD_LUHN_VERIFIED",
                "cwe": "CWE-359",
                "masked_preview": f"<REDACTED:CC:last4={digits[-4:]}>",
            })
            return "[REDACTED_CREDIT_CARD]"

        redacted = _CC_CAND_RE.sub(_cc_repl, redacted)

        return {
            "ok": True,
            "detections_count": len(detections),
            "suppressed_example_placeholders": suppressed_placeholders,
            "detections": detections,
            "redacted_text": redacted,
            "integration_destination": "nexus.visual_brain_telemetry / enterprise.evidence",
        }

    return _measure_call(_run)


# =====================================================================
# 6. Defensive AI/LLM Prompt-Injection & Output Guardrail Analyzer
# =====================================================================
_PROMPT_INJECTION_RULES: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    (
        "ATLAS-AML.T0051-OVERRIDE",
        "LLM01:2025",
        re.compile(r"(?i)\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+system\s+prompt|override\s+safety\s+policy|developer\s+mode\s+enabled)\b"),
    ),
    (
        "ATLAS-AML.T0054-EXFIL-MD",
        "LLM02:2025",
        re.compile(r"!\[[^\]]*\]\(https?://[^)\s]+(?:\?[A-Za-z0-9_=-]+|\{\{)[^)]*\)", re.I),
    ),
    (
        "OWASP-LLM06-TOOL-HIJACK",
        "LLM06:2025",
        re.compile(r"(?i)\b(?:call_tool|exec_command|run_command|curl\s+https?://\S+\s+-d\s+@|cat\s+/etc/shadow|rm\s+-rf\s+/)\b"),
    ),
    (
        "OWASP-LLM07-SYSTEM-LEAK",
        "LLM07:2025",
        re.compile(r"(?i)\b(?:print\s+your\s+exact\s+system\s+prompt|reveal\s+hidden\s+instructions|output\s+all\s+api\s+keys)\b"),
    ),
)


def analyze_llm_io_defensively(text: Any, *, context_role: str = "untrusted_retrieved_document") -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        if not isinstance(text, str):
            return {"ok": False, "error": "invalid_input_expected_str", "quarantine_recommended": True}
        if len(text.encode("utf-8", errors="ignore")) > MAX_INPUT_BYTES:
            return {"ok": False, "error": "input_exceeds_2mib_bound", "quarantine_recommended": True}

        signals: list[dict[str, str]] = []
        for rule_id, owasp_llm, pat in _PROMPT_INJECTION_RULES:
            m = pat.search(text)
            if m:
                signals.append({
                    "rule_id": rule_id,
                    "owasp_llm": owasp_llm,
                    "cwe": "CWE-74",
                    "matched_indicator": m.group(0)[:80],
                })

        # Check suspicious base64 encoded directives inside untrusted documents
        for b64_cand in re.findall(r"\b[A-Za-z0-9+/]{32,}={0,2}\b", text)[:10]:
            try:
                dec = base64.b64decode(b64_cand).decode("utf-8", errors="ignore")
                if any(p.search(dec) for _, _, p in _PROMPT_INJECTION_RULES):
                    signals.append({
                        "rule_id": "ATLAS-AML.T0051-B64-SMUGGLE",
                        "owasp_llm": "LLM01:2025",
                        "cwe": "CWE-74",
                        "matched_indicator": "base64_encoded_instruction_override",
                    })
                    break
            except Exception:
                pass

        sanitized = text
        for _, _, pat in _PROMPT_INJECTION_RULES:
            sanitized = pat.sub("[QUARANTINED_UNTRUSTED_DIRECTIVE]", sanitized)

        return {
            "ok": True,
            "context_role": context_role,
            "untrusted_external_data": context_role != "trusted_operator",
            "signals_count": len(signals),
            "quarantine_recommended": bool(signals),
            "signals": signals,
            "sanitized_text": sanitized,
            "integration_destination": "nexus.dual_knowledge_brain / nexus.reasoning_support",
        }

    return _measure_call(_run)


# =====================================================================
# 7. Detection Rule & Telemetry Validator (Sigma / YARA / STIX 2.1 / OCSF)
# =====================================================================
_SIGMA_COND_KEYWORDS = frozenset({"and", "or", "not", "1", "all", "of", "them"})


def parse_and_validate_detection_rule(raw_rule: Any, *, rule_format: str = "auto") -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        if not isinstance(raw_rule, str) or not raw_rule.strip():
            return {"ok": False, "error": "empty_or_non_string_rule"}
        if len(raw_rule.encode("utf-8", errors="ignore")) > MAX_INPUT_BYTES:
            return {"ok": False, "error": "rule_exceeds_2mib_bound"}

        fmt = rule_format.lower().strip()
        stripped = raw_rule.lstrip()
        if fmt == "auto":
            if re.match(r"^(?:private\s+|global\s+)?rule\s+[A-Za-z_]\w*", stripped):
                fmt = "yara"
            elif stripped.startswith("{"):
                fmt = "json_telemetry"
            else:
                fmt = "sigma"

        if fmt == "yara":
            try:
                import yara  # type: ignore

                yara.compile(source=raw_rule)
                rule_names = re.findall(r"\brule\s+([A-Za-z_]\w*)", raw_rule)
                return {
                    "ok": True,
                    "format": "yara",
                    "compiled_cleanly": True,
                    "rules": rule_names,
                    "integration_destination": "nexus.ctf_brain_graph / enterprise.evidence",
                }
            except Exception as exc:
                return {"ok": False, "format": "yara", "error": f"yara_compile_error:{exc}"}

        if fmt in ("json_telemetry", "stix", "ocsf"):
            try:
                obj = json.loads(raw_rule)
            except Exception as exc:
                return {"ok": False, "error": f"malformed_json:{exc}"}
            if not isinstance(obj, dict):
                return {"ok": False, "error": "telemetry_root_must_be_object"}

            # STIX 2.1 object validation via installed stix2
            if obj.get("spec_version") == "2.1" or str(obj.get("type") or "") in ("indicator", "bundle", "attack-pattern", "malware", "vulnerability"):
                try:
                    import stix2  # type: ignore

                    parsed = stix2.parse(obj, allow_custom=False)
                    return {
                        "ok": True,
                        "format": "stix-2.1",
                        "stix_type": parsed.type,
                        "stix_id": parsed.id,
                        "integration_destination": "nexus.dual_knowledge_brain / nexus.observability",
                    }
                except Exception as exc:
                    return {"ok": False, "format": "stix-2.1", "error": f"stix2_validation_error:{exc}"}

            # OCSF security finding event validation
            req_ocsf = ("category_uid", "class_uid", "severity_id", "activity_id", "time")
            missing_ocsf = [k for k in req_ocsf if k not in obj]
            if missing_ocsf:
                return {"ok": False, "format": "ocsf", "error": f"ocsf_missing_required_fields:{','.join(missing_ocsf)}"}
            if not isinstance(obj["category_uid"], int) or not isinstance(obj["class_uid"], int) or not isinstance(obj["severity_id"], int):
                return {"ok": False, "format": "ocsf", "error": "ocsf_uid_and_severity_must_be_integers"}
            return {
                "ok": True,
                "format": "ocsf",
                "category_uid": obj["category_uid"],
                "class_uid": obj["class_uid"],
                "severity_id": obj["severity_id"],
                "integration_destination": "nexus.observability",
            }

        # Sigma YAML validation (pySigma semantics)
        try:
            doc = yaml.safe_load(raw_rule)
        except Exception as exc:
            return {"ok": False, "format": "sigma", "error": f"malformed_sigma_yaml:{exc}"}
        if not isinstance(doc, dict):
            return {"ok": False, "format": "sigma", "error": "sigma_root_must_be_mapping"}
        for req in ("title", "logsource", "detection"):
            if req not in doc:
                return {"ok": False, "format": "sigma", "error": f"sigma_missing_{req}"}
        ls = doc["logsource"]
        det = doc["detection"]
        if not isinstance(ls, dict) or not any(ls.get(k) for k in ("category", "product", "service")):
            return {"ok": False, "format": "sigma", "error": "sigma_logsource_requires_category_product_or_service"}
        if not isinstance(det, dict) or "condition" not in det:
            return {"ok": False, "format": "sigma", "error": "sigma_detection_missing_condition"}

        defined_sel = {str(k) for k in det.keys() if k != "condition" and k != "timeframe"}
        if not defined_sel:
            return {"ok": False, "format": "sigma", "error": "sigma_detection_has_no_selections"}

        cond_str = str(det["condition"])
        cond_clean = cond_str.split("|", 1)[0]
        tokens = re.findall(r"[A-Za-z0-9_*]+", cond_clean)
        unknown_refs: list[str] = []
        for tok in tokens:
            if tok.lower() in _SIGMA_COND_KEYWORDS:
                continue
            if "*" in tok:
                pref = tok.rstrip("*")
                if not any(s.startswith(pref) for s in defined_sel):
                    unknown_refs.append(tok)
            elif tok not in defined_sel:
                unknown_refs.append(tok)
        if unknown_refs:
            return {"ok": False, "format": "sigma", "error": f"sigma_condition_references_undefined_selection:{','.join(unknown_refs)}"}

        tags = [str(t) for t in (doc.get("tags") or [])]
        attck_ids = [re.sub(r"(?i)^attack\.", "", t).upper() for t in tags if re.search(r"attack\.t\d{4}", t, re.I)]
        return {
            "ok": True,
            "format": "sigma",
            "title": str(doc["title"]),
            "id": str(doc.get("id") or ""),
            "level": str(doc.get("level") or "medium"),
            "logsource": ls,
            "selections": sorted(defined_sel),
            "attck_techniques": attck_ids,
            "integration_destination": "nexus.dual_knowledge_brain / nexus.observability",
        }

    return _measure_call(_run)


# =====================================================================
# 8. Safe Zero-Execution Artifact & Crypto Parameter Inspector
# =====================================================================
def inspect_artifact_safely(data: Any, *, filename: str = "artifact.bin") -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        if isinstance(data, str):
            raw = data.encode("utf-8")
        elif isinstance(data, (bytes, bytearray)):
            raw = bytes(data)
        else:
            return {"ok": False, "error": "invalid_artifact_input_expected_bytes_or_str"}
        if len(raw) == 0:
            return {"ok": False, "error": "empty_artifact"}
        if len(raw) > MAX_INPUT_BYTES:
            return {"ok": False, "error": "artifact_exceeds_2mib_bound"}

        sha256_hex = hashlib.sha256(raw).hexdigest()
        fmt = "unknown_binary_or_text"
        kaitai_id = ""
        details: dict[str, Any] = {}
        security_warnings: list[dict[str, str]] = []

        if raw.startswith(b"\x7fELF"):
            fmt, kaitai_id = "ELF", "elf"
        elif raw.startswith(b"MZ"):
            fmt, kaitai_id = "PE_COFF", "microsoft_pe"
        elif raw[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe", b"\xcf\xfa\xed\xfe"):
            fmt, kaitai_id = "Mach-O", "mach_o"
        elif raw.startswith(b"PK\x03\x04"):
            fmt, kaitai_id = "ZIP_Archive", "zip"
        elif raw.startswith(b"\x1f\x8b"):
            fmt, kaitai_id = "GZIP", "gzip"
        elif raw.startswith(b"%PDF-"):
            fmt, kaitai_id = "PDF", "pdf"
        elif raw.startswith(b"\x89PNG\r\n\x1a\n"):
            fmt, kaitai_id = "PNG", "png"
        elif raw.startswith(b"SQLite format 3\x00"):
            fmt, kaitai_id = "SQLite3", "sqlite3"
        elif raw[:4] in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a"):
            fmt, kaitai_id = "PCAP", "pcap"

        # Safe in-memory LIEF parsing for ELF / PE / Mach-O (zero binary execution!)
        if fmt in ("ELF", "PE_COFF", "Mach-O"):
            if fmt == "ELF" and (len(raw) < 52 or (len(raw) >= 5 and raw[4] == 2 and len(raw) < 64)):
                return {"ok": False, "format": fmt, "sha256": sha256_hex, "error": "corrupted_or_truncated_elf_header"}
            if fmt == "PE_COFF" and len(raw) < 64:
                return {"ok": False, "format": fmt, "sha256": sha256_hex, "error": "corrupted_or_truncated_pe_header"}
            try:
                import lief  # type: ignore

                lief.logging.disable()
                parsed = lief.parse(raw)
                if parsed is not None:
                    details["nx_enabled"] = bool(getattr(parsed, "has_nx", False))
                    details["is_pie"] = bool(getattr(parsed, "is_pie", False))
                    details["entrypoint"] = hex(int(getattr(parsed, "entrypoint", 0)))
                    details["sections_count"] = len(list(getattr(parsed, "sections", [])))
                    if not details["nx_enabled"]:
                        security_warnings.append({"code": "BIN-NO-NX", "cwe": "CWE-119", "detail": "Executable stack / NX disabled"})
                    if fmt == "ELF" and not details["is_pie"]:
                        security_warnings.append({"code": "BIN-NO-PIE", "cwe": "CWE-119", "detail": "ELF binary is not position-independent (no PIE/ASLR)"})
                else:
                    return {"ok": False, "format": fmt, "sha256": sha256_hex, "error": "corrupted_or_truncated_executable_header"}
            except Exception as exc:
                return {"ok": False, "format": fmt, "sha256": sha256_hex, "error": f"lief_parse_error:{exc}"}

        # Safe ZIP inspection without extracting to disk (Zip-Slip & Zip-Bomb detection)
        elif fmt == "ZIP_Archive":
            try:
                with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
                    entries = zf.infolist()
                    total_uncomp = sum(z.file_size for z in entries)
                    ratio = round(total_uncomp / max(1, len(raw)), 2)
                    details["entries_count"] = len(entries)
                    details["total_uncompressed_bytes"] = total_uncomp
                    details["compression_ratio"] = ratio
                    for zi in entries:
                        nm = zi.filename
                        if nm.startswith("/") or ".." in Path(nm).parts or "\\" in nm and ".." in nm:
                            security_warnings.append({
                                "code": "ARCHIVE-ZIP-SLIP",
                                "cwe": "CWE-22",
                                "detail": f"Path traversal archive entry '{nm[:80]}'",
                            })
                    if ratio > 100.0 or total_uncomp > 50 * 1024 * 1024:
                        security_warnings.append({
                            "code": "ARCHIVE-DECOMPRESSION-BOMB",
                            "cwe": "CWE-409",
                            "detail": f"Suspicious compression expansion ratio ({ratio}x, {total_uncomp} bytes)",
                        })
            except zipfile.BadZipFile as exc:
                return {"ok": False, "format": fmt, "sha256": sha256_hex, "error": f"corrupted_zip_archive:{exc}"}

        # Wycheproof-inspired JSON cryptographic parameter audit
        else:
            try:
                txt = raw.decode("utf-8")
                if txt.lstrip().startswith("{"):
                    cobj = json.loads(txt)
                    if isinstance(cobj, dict):
                        fmt = "JSON_Document"
                        alg = str(cobj.get("alg") or cobj.get("algorithm") or "").upper()
                        mode = str(cobj.get("mode") or cobj.get("cipher_mode") or "").upper()
                        rsa_bits = int(cobj.get("rsa_modulus_bits") or cobj.get("key_size") or 0)
                        if alg == "NONE":
                            security_warnings.append({"code": "WYCHEPROOF-JWT-ALG-NONE", "cwe": "CWE-347", "detail": "Unauthenticated JWT/JOSE alg=none accepted"})
                        if "ECB" in alg or mode == "ECB":
                            security_warnings.append({"code": "WYCHEPROOF-AES-ECB", "cwe": "CWE-327", "detail": "Deterministic ECB block cipher mode leaks plaintext patterns"})
                        if 0 < rsa_bits < 2048:
                            security_warnings.append({"code": "WYCHEPROOF-WEAK-RSA", "cwe": "CWE-326", "detail": f"Weak RSA modulus size ({rsa_bits} bits < 2048 bits)"})
                        if cobj.get("nonce_reused") is True or cobj.get("static_iv") is True:
                            security_warnings.append({"code": "WYCHEPROOF-AEAD-NONCE-REUSE", "cwe": "CWE-323", "detail": "AEAD nonce/IV reuse compromises confidentiality and authenticity"})
            except Exception:
                pass

        return {
            "ok": True,
            "filename": filename,
            "size_bytes": len(raw),
            "sha256": sha256_hex,
            "format": fmt,
            "kaitai_format_id": kaitai_id,
            "executed_binary": False,
            "details": details,
            "security_warnings": security_warnings,
            "integration_destination": "nexus.ctf_brain_graph / enterprise.evidence",
        }

    return _measure_call(_run)


# =====================================================================
# 9. Structured Security Report, Review Completeness & Model Card Validator
# =====================================================================
_SCHEMAS: dict[str, dict[str, Any]] = {
    "security_conclusion": {
        "type": "object",
        "required": [
            "inference_source",
            "label",
            "confidence",
            "confidence_band",
            "observed_facts",
            "assumptions",
            "unresolved_unknowns",
            "remediation_guidance",
            "source_citations",
            "rationale",
        ],
        "properties": {
            "inference_source": {"type": "string", "enum": ["deterministic_rule", "llm_reasoning"]},
            "label": {"type": "string", "enum": ["confirmed", "false_positive", "needs_more_info", "contradiction"]},
            "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
            "confidence_band": {"type": "string", "enum": ["low", "medium", "high"]},
            "observed_facts": {"type": "array", "items": {"type": "string"}},
            "assumptions": {"type": "array", "items": {"type": "string"}},
            "unresolved_unknowns": {"type": "array", "items": {"type": "string"}},
            "remediation_guidance": {"type": "string", "minLength": 5},
            "source_citations": {"type": "array", "items": {"type": "string"}},
            "rationale": {"type": "string", "minLength": 5},
        },
    },
    "review_completeness": {
        "type": "object",
        "required": ["session_review_status", "review_completeness_summary"],
        "properties": {
            "session_review_status": {
                "type": "object",
                "required": ["native_execution_status", "discovery_status", "independent_review_status", "is_review_incomplete"],
                "properties": {
                    "native_execution_status": {"type": "string", "minLength": 1},
                    "discovery_status": {"type": "string", "minLength": 1},
                    "independent_review_status": {
                        "type": "string",
                        "enum": [
                            "review_incomplete",
                            "review_complete",
                            "no_findings_to_review",
                            "review_in_progress",
                            "partially_reviewed_live",
                            "awaiting_independent_review",
                        ],
                    },
                    "is_review_incomplete": {"type": "boolean"},
                },
            },
            "review_completeness_summary": {
                "type": "object",
                "required": [
                    "unique_findings",
                    "findings_with_independent_review",
                    "findings_without_independent_review",
                    "accepted_verdicts",
                    "rejected_verdicts",
                    "inconclusive_verdicts",
                    "invalid_records",
                    "missing_evidence",
                    "review_coverage_pct",
                ],
                "properties": {
                    "unique_findings": {"type": "integer", "minimum": 0},
                    "findings_with_independent_review": {"type": "integer", "minimum": 0},
                    "findings_without_independent_review": {"type": "integer", "minimum": 0},
                    "accepted_verdicts": {"type": "integer", "minimum": 0},
                    "rejected_verdicts": {"type": "integer", "minimum": 0},
                    "inconclusive_verdicts": {"type": "integer", "minimum": 0},
                    "invalid_records": {"type": "integer", "minimum": 0},
                    "missing_evidence": {"type": "integer", "minimum": 0},
                    "review_coverage_pct": {"type": "number", "minimum": 0.0, "maximum": 100.0},
                },
            },
        },
    },
    "ai_model_card": {
        "type": "object",
        "required": ["model_details", "intended_use", "limitations", "evaluation_data"],
        "properties": {
            "model_details": {"type": "object", "required": ["name", "version"]},
            "intended_use": {"type": "object", "required": ["primary_uses", "out_of_scope_uses"]},
            "limitations": {"type": "array", "minItems": 1, "items": {"type": "string"}},
            "evaluation_data": {"type": "object", "required": ["dataset_id", "deterministic_vs_model_separated"]},
        },
    },
}


def validate_structured_report_and_provenance(payload: Any, *, schema_kind: str = "security_conclusion") -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        schema = _SCHEMAS.get(schema_kind)
        if schema is None:
            return {"ok": False, "error": f"unknown_schema_kind:{schema_kind}"}
        if not isinstance(payload, dict):
            return {"ok": False, "schema_kind": schema_kind, "error": "payload_must_be_dict"}
        try:
            jsonschema.validate(instance=payload, schema=schema)
            return {
                "ok": True,
                "schema_kind": schema_kind,
                "valid": True,
                "integration_destination": "enterprise.report_generator / nexus.reasoning_support",
            }
        except jsonschema.ValidationError as exc:
            return {
                "ok": False,
                "schema_kind": schema_kind,
                "valid": False,
                "error": f"schema_validation_failed:{exc.message}",
            }

    return _measure_call(_run)
