#!/usr/bin/env python3
"""
STRIX Phase 4.9 / 4.9.1 — Defensive Cybersecurity, Cryptographic Provenance & Artifact
Analysis Integrations (`$STRIX_CTF_HOME/nexus/phase49_defensive_integrations.py`).

Implements 9 bounded, offline-only, zero-execution defensive components:
  1. analyze_python_source_defensively
  2. parse_and_validate_sbom
  3. validate_slsa_provenance_attestation (with real DSSE v1.0 PAE Ed25519/ECDSA/RSA verification)
  4. validate_container_and_k8s_config
  5. scan_and_redact_sensitive_data
  6. analyze_llm_io_defensively
  7. parse_and_validate_detection_rule
  8. inspect_artifact_safely
  9. validate_structured_report_and_provenance

Strict Safety & Resource Invariants:
  - Never executes unknown binaries, shell scripts, subprocesses, or network calls.
  - Enforces strict input byte bounds (MAX_INPUT_BYTES = 2 MiB), nesting depth bounds (<= 64),
    duplicate-key rejection, and deterministic fail-closed handling on malformed inputs.
  - Preserves caller tracemalloc sessions and caches compiled JSON schemas.
  - Emits lightweight, secret-free utilization telemetry separating controlled tests from production.
"""
from __future__ import annotations

import ast
import base64
import datetime
import functools
import gzip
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
MAX_NESTING_DEPTH = 64
RESEARCH_PHASE49 = (__import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent))) / "research/phase49")

SUPPORTED_CYCLONEDX_VERSIONS = frozenset({"1.2", "1.3", "1.4", "1.5", "1.6"})
SUPPORTED_SPDX_VERSIONS = frozenset({"SPDX-2.2", "SPDX-2.3"})


def _notify_import() -> None:
    try:
        from nexus.phase49_utilization_tracker import NINE_DEFENSIVE_COMPONENTS, register_component_import

        for fn in NINE_DEFENSIVE_COMPONENTS:
            register_component_import(fn)
    except Exception:
        pass


_notify_import()


def _measure_call(
    component_id: str,
    fn: Any,
    *,
    source_id: str = "phase49_defensive_integrations",
    invocation_context: str = "",
) -> dict[str, Any]:
    already_tracing = tracemalloc.is_tracing()
    base_cur = 0
    if already_tracing:
        base_cur, _ = tracemalloc.get_traced_memory()
    else:
        tracemalloc.start()
    t0 = time.perf_counter()
    out: dict[str, Any] = {"ok": False, "error": "uninitialized"}
    try:
        out = fn()
    finally:
        elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        if already_tracing:
            cur_after, peak_b = tracemalloc.get_traced_memory()
            mem_kb = round(max(0, cur_after - base_cur) / 1024.0, 2)
        else:
            _, peak_b = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            mem_kb = round(peak_b / 1024.0, 2)
    res_usage = {"elapsed_ms": elapsed_ms, "peak_memory_kb": mem_kb}
    if isinstance(out, dict):
        out["resource_usage"] = res_usage
    try:
        from nexus.phase49_utilization_tracker import record_phase49_telemetry_event

        ok_flag = bool(isinstance(out, dict) and out.get("ok"))
        record_phase49_telemetry_event(
            event_kind="defensive_component_invocation",
            component_id=component_id,
            source_id=source_id,
            source_revision="4.9.1",
            invocation_context=invocation_context,
            duration_ms=elapsed_ms,
            result_status="completed" if ok_flag else "failed",
            error_category=str((out or {}).get("error") or "") if not ok_flag else "",
            resource_overhead=res_usage,
            output_validated=bool(ok_flag and component_id == "validate_structured_report_and_provenance"),
        )
    except Exception:
        pass
    return out


class _DuplicateKeyError(ValueError):
    pass


class _DepthExceededError(ValueError):
    pass


def _check_depth(obj: Any, max_depth: int = MAX_NESTING_DEPTH) -> None:
    stack: list[tuple[Any, int]] = [(obj, 0)]
    while stack:
        cur, d = stack.pop()
        if d > max_depth:
            raise _DepthExceededError(f"nesting_depth_exceeds_{max_depth}")
        if isinstance(cur, dict):
            for v in cur.values():
                if isinstance(v, (dict, list)):
                    stack.append((v, d + 1))
        elif isinstance(cur, list):
            for v in cur:
                if isinstance(v, (dict, list)):
                    stack.append((v, d + 1))


def _loads_bounded_json(text: str, *, reject_duplicate_keys: bool = True, max_depth: int = MAX_NESTING_DEPTH) -> Any:
    # Fast structural brace/bracket nesting guard before json.loads
    depth = 0
    in_str = False
    esc = False
    for ch in text:
        if esc:
            esc = False
            continue
        if ch == "\\" and in_str:
            esc = True
            continue
        if ch == '"':
            in_str = not in_str
            continue
        if not in_str:
            if ch in "{[":
                depth += 1
                if depth > max_depth:
                    raise _DepthExceededError(f"json_nesting_depth_exceeds_{max_depth}")
            elif ch in "}]":
                depth = max(0, depth - 1)

    if reject_duplicate_keys:
        def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
            d: dict[str, Any] = {}
            for k, v in pairs:
                if k in d:
                    raise _DuplicateKeyError(f"duplicate_json_key:{k}")
                d[k] = v
            return d

        parsed = json.loads(text, object_pairs_hook=_no_dup_pairs)
    else:
        parsed = json.loads(text)
    _check_depth(parsed, max_depth=max_depth)
    return parsed


class _UniqueKeyBoundedSafeLoader(yaml.SafeLoader):
    pass


def _construct_unique_mapping(loader: yaml.Loader, node: yaml.nodes.MappingNode, deep: bool = False) -> dict[Any, Any]:
    mapping: dict[Any, Any] = {}
    for key_node, value_node in node.value:
        key = loader.construct_object(key_node, deep=deep)
        if key in mapping:
            raise _DuplicateKeyError(f"duplicate_yaml_key:{key}")
        mapping[key] = loader.construct_object(value_node, deep=deep)
    return mapping


_UniqueKeyBoundedSafeLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG,
    _construct_unique_mapping,
)


def _loads_bounded_yaml_all(text: str, *, max_depth: int = MAX_NESTING_DEPTH) -> list[Any]:
    # Pre-check indentation depth to avoid deep recursion DoS
    indent_levels: set[int] = set()
    for ln in text.splitlines():
        s = ln.lstrip(" ")
        if s and not s.startswith("#"):
            indent_levels.add(len(ln) - len(s))
            if len(indent_levels) > max_depth:
                raise _DepthExceededError(f"yaml_nesting_depth_exceeds_{max_depth}")
    docs = [d for d in yaml.load_all(text, Loader=_UniqueKeyBoundedSafeLoader) if d is not None]
    for d in docs:
        _check_depth(d, max_depth=max_depth)
    return docs


def _decode_bounded_text(raw: Any, *, err_type: str, err_bound: str) -> tuple[bool, str]:
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) > MAX_INPUT_BYTES:
            return False, err_bound
        try:
            txt = bytes(raw).decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            return False, f"invalid_utf8_encoding:{exc.reason}"
        return True, txt
    if isinstance(raw, str):
        try:
            enc = raw.encode("utf-8", errors="strict")
        except UnicodeEncodeError as exc:
            return False, f"invalid_unicode_surrogate:{exc.reason}"
        if len(enc) > MAX_INPUT_BYTES:
            return False, err_bound
        return True, raw
    return False, err_type


# =====================================================================
# 1. Static Python Secure-Code AST Analyzer (Bandit / Semgrep patterns)
# =====================================================================
_SQL_KEYWORDS_RE = re.compile(r"\b(?:SELECT|INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b", re.I)
_SECRET_VAR_RE = re.compile(r"(?:api_?key|secret|passwd|password|private_?key|access_?token|auth_?token)", re.I)
_PLACEHOLDER_SECRET_RE = re.compile(
    r"^(?:example|test|dummy|changeme|placeholder|your[_-]|none|null|redacted|<.*>|\$\{.*\}|AKIAIOSFODNN7EXAMPLE)",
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


def analyze_python_source_defensively(source_code: Any, *, filename: str = "fixture.py", invocation_context: str = "") -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        if not isinstance(source_code, str):
            return {"ok": False, "error": "invalid_input_type_expected_str", "findings": [], "integration_destination": "nexus.reasoning_support::review_local_code_or_rule_defensively"}
        ok_u, txt_or_err = _decode_bounded_text(source_code, err_type="invalid_input_type_expected_str", err_bound="input_exceeds_2mib_bound")
        if not ok_u:
            return {"ok": False, "error": txt_or_err, "findings": [], "integration_destination": "nexus.reasoning_support::review_local_code_or_rule_defensively"}
        if not txt_or_err.strip():
            return {"ok": False, "error": "empty_source_code", "findings": [], "integration_destination": "nexus.reasoning_support::review_local_code_or_rule_defensively"}
        try:
            tree = ast.parse(txt_or_err, filename=filename)
        except (SyntaxError, RecursionError, MemoryError) as exc:
            lineno = getattr(exc, "lineno", 0)
            msg = getattr(exc, "msg", str(exc))
            return {
                "ok": False,
                "error": f"python_syntax_error:line_{lineno}:{msg}",
                "findings": [],
                "integration_destination": "nexus.reasoning_support::review_local_code_or_rule_defensively",
            }
        visitor = _DefensivePythonASTVisitor()
        visitor.visit(tree)
        return {
            "ok": True,
            "filename": filename,
            "findings_count": len(visitor.findings),
            "findings": visitor.findings,
            "cwe_summary": sorted({f["cwe"] for f in visitor.findings}),
            "integration_destination": "nexus.reasoning_support::review_local_code_or_rule_defensively",
        }

    return _measure_call("analyze_python_source_defensively", _run, source_id="pycqa_bandit_ast", invocation_context=invocation_context)


# =====================================================================
# 2. CycloneDX & SPDX SBOM Parser & Validator (CycloneDX + SPDX + SCVS)
# =====================================================================
@functools.lru_cache(maxsize=8)
def _load_cached_cyclonedx_schema(spec_ver: str) -> dict[str, Any] | None:
    schema_file = RESEARCH_PHASE49 / "cybersecurity_standards" / "specification" / "schema" / f"bom-{spec_ver}.schema.json"
    if not schema_file.is_file():
        return None
    try:
        obj = json.loads(schema_file.read_text(encoding="utf-8"))
        return obj if isinstance(obj, dict) and "properties" in obj else None
    except Exception:
        return None


def parse_and_validate_sbom(raw_content: Any, *, invocation_context: str = "") -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        ok_t, text = _decode_bounded_text(raw_content, err_type="invalid_sbom_input_type", err_bound="sbom_exceeds_2mib_bound")
        if not ok_t:
            return {"ok": False, "error": text, "components": []}
        if not text.strip():
            return {"ok": False, "error": "empty_sbom_input", "components": []}

        try:
            doc = _loads_bounded_json(text, reject_duplicate_keys=True)
        except (_DuplicateKeyError, _DepthExceededError) as exc:
            return {"ok": False, "error": str(exc), "components": []}
        except Exception as exc:
            return {"ok": False, "error": f"malformed_json:{exc}", "components": []}
        if not isinstance(doc, dict):
            return {"ok": False, "error": "sbom_root_must_be_object", "components": []}

        # CycloneDX detection
        if doc.get("bomFormat") == "CycloneDX" or ("specVersion" in doc and "components" in doc):
            spec_ver = str(doc.get("specVersion") or "")
            if doc.get("bomFormat") != "CycloneDX" or not spec_ver:
                return {"ok": False, "error": "cyclonedx_missing_bomFormat_or_specVersion", "components": []}
            if spec_ver not in SUPPORTED_CYCLONEDX_VERSIONS:
                return {"ok": False, "error": f"unsupported_cyclonedx_specVersion:{spec_ver}", "components": []}
            comps = doc.get("components")
            if not isinstance(comps, list):
                return {"ok": False, "error": "cyclonedx_components_must_be_array", "components": []}

            schema_obj = _load_cached_cyclonedx_schema(spec_ver)
            schema_checked = schema_obj is not None
            schema_errors: list[str] = []
            if not isinstance(doc.get("version", 1), int) or isinstance(doc.get("version", 1), bool):
                schema_errors.append("version_must_be_integer")

            inventory: list[dict[str, Any]] = []
            missing_hashes = 0
            missing_licenses = 0
            for c in comps:
                if not isinstance(c, dict) or not str(c.get("name") or "").strip():
                    schema_errors.append("component_missing_required_name")
                    continue
                hashes_l = c.get("hashes") or []
                lics = c.get("licenses") or []
                if not hashes_l:
                    missing_hashes += 1
                if not lics:
                    missing_licenses += 1
                inventory.append({
                    "name": str(c.get("name")),
                    "version": str(c.get("version") or ""),
                    "purl": str(c.get("purl") or ""),
                    "type": str(c.get("type") or "library"),
                    "has_hash": bool(hashes_l),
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
                "integration_destination": "enterprise.report_generator::run_offline_defensive_report_validations",
            }

        # SPDX 2.2 / 2.3 detection
        if "spdxVersion" in doc or "SPDXID" in doc:
            spdx_ver = str(doc.get("spdxVersion") or "")
            if not spdx_ver.startswith("SPDX-") or not doc.get("SPDXID") or not doc.get("name"):
                return {"ok": False, "error": "spdx_missing_required_header_fields", "components": []}
            if spdx_ver not in SUPPORTED_SPDX_VERSIONS:
                return {"ok": False, "error": f"unsupported_spdx_version:{spdx_ver}", "components": []}
            pkgs = doc.get("packages") or []
            if not isinstance(pkgs, list):
                return {"ok": False, "error": "spdx_packages_must_be_array", "components": []}
            inventory = []
            missing_hashes = 0
            missing_licenses = 0
            for p in pkgs:
                if not isinstance(p, dict) or not str(p.get("name") or "").strip():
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
                "integration_destination": "enterprise.report_generator::run_offline_defensive_report_validations",
            }

        return {"ok": False, "error": "unrecognized_sbom_format_expected_CycloneDX_or_SPDX", "components": []}

    return _measure_call("parse_and_validate_sbom", _run, source_id="cyclonedx_spdx_scvs", invocation_context=invocation_context)


# =====================================================================
# 3. SLSA v1.0 & in-toto Provenance + DSSE v1.0 Cryptographic Verifier
# =====================================================================
def compute_dsse_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """Official DSSE v1.0 Pre-Authentication Encoding (PAE)."""
    pt_b = payload_type.encode("utf-8")
    return (
        b"DSSEv1 "
        + str(len(pt_b)).encode("ascii")
        + b" "
        + pt_b
        + b" "
        + str(len(payload_bytes)).encode("ascii")
        + b" "
        + payload_bytes
    )


def _verify_dsse_signature_with_pem(pae_bytes: bytes, sig_bytes: bytes, public_key_pem: str) -> tuple[bool, str, str]:
    """Verify DSSE PAE signature mathematically using python-cryptography (Ed25519, ECDSA-P256/384, RSA>=2048)."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa

    try:
        pub = serialization.load_pem_public_key(public_key_pem.encode("utf-8"))
    except Exception as exc:
        return False, "unsupported_or_malformed_public_key", str(exc)

    if isinstance(pub, ed25519.Ed25519PublicKey):
        try:
            pub.verify(sig_bytes, pae_bytes)
            return True, "Ed25519", ""
        except InvalidSignature:
            return False, "Ed25519", "ed25519_signature_verification_failed"
    if isinstance(pub, ec.EllipticCurvePublicKey):
        if pub.curve.name not in ("secp256r1", "secp384r1", "secp521r1"):
            return False, pub.curve.name, f"unsupported_ec_curve:{pub.curve.name}"
        hash_alg = hashes.SHA256() if pub.curve.name == "secp256r1" else (hashes.SHA384() if pub.curve.name == "secp384r1" else hashes.SHA512())
        try:
            pub.verify(sig_bytes, pae_bytes, ec.ECDSA(hash_alg))
            return True, f"ECDSA-{pub.curve.name}", ""
        except InvalidSignature:
            return False, f"ECDSA-{pub.curve.name}", "ecdsa_signature_verification_failed"
    if isinstance(pub, rsa.RSAPublicKey):
        if pub.key_size < 2048:
            return False, f"RSA-{pub.key_size}", "weak_rsa_public_key_under_2048_bits"
        try:
            pub.verify(sig_bytes, pae_bytes, padding.PKCS1v15(), hashes.SHA256())
            return True, f"RSA-{pub.key_size}-PKCS1v15-SHA256", ""
        except InvalidSignature:
            try:
                pub.verify(
                    sig_bytes,
                    pae_bytes,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.AUTO),
                    hashes.SHA256(),
                )
                return True, f"RSA-{pub.key_size}-PSS-SHA256", ""
            except InvalidSignature:
                return False, f"RSA-{pub.key_size}", "rsa_signature_verification_failed"
    return False, type(pub).__name__, "unsupported_asymmetric_key_type"


def audit_historical_seal_provenance_class(verification_record: dict[str, Any]) -> dict[str, Any]:
    """
    Section 14 safeguard: explicitly label historical STRIX sv=1/sv=2 verification_records
    seals as unkeyed SHA-256 content digests (`digest_only_unauthenticated`), never upgrading
    them into cryptographically authenticated signer records.
    """
    seal = str(verification_record.get("seal_sha256") or "").strip()
    has_64hex = bool(re.fullmatch(r"[0-9a-fA-F]{64}", seal))
    return {
        "provenance_class": "digest_only_unauthenticated" if has_64hex else "unsealed_record",
        "digest_present": has_64hex,
        "signature_present": False,
        "signature_mathematically_verified": False,
        "trusted_signer_identity": False,
        "complete_provenance_assurance": False,
        "limitation_notice": "Historical sv=1/sv=2 seal_sha256 is an unkeyed SHA-256 content digest, not an asymmetric cryptographic signature.",
    }


def validate_slsa_provenance_attestation(
    raw_attestation: Any,
    *,
    artifact_sha256: str = "",
    public_key_pem: str = "",
    trusted_builder_ids: list[str] | None = None,
    transparency_log_verified: bool = False,
    require_signature_verification: bool = False,
    invocation_context: str = "",
) -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        assurance = {
            "valid_json_structure": False,
            "valid_dsse_envelope": False,
            "valid_payload_encoding": False,
            "valid_statement_schema": False,
            "artifact_digest_match": False,
            "signature_present": False,
            "signature_mathematically_verified": False,
            "trusted_signer_identity": False,
            "trusted_key_or_certificate": False,
            "transparency_log_verification": bool(transparency_log_verified),
            "complete_provenance_assurance": False,
        }

        ok_t, text = _decode_bounded_text(raw_attestation, err_type="invalid_attestation_input_type", err_bound="attestation_exceeds_2mib_bound")
        if not ok_t:
            return {"ok": False, "error": text, "assurance_levels": assurance, **assurance}
        if not text.strip():
            return {"ok": False, "error": "empty_attestation_input", "assurance_levels": assurance, **assurance}

        try:
            env = _loads_bounded_json(text, reject_duplicate_keys=True)
        except (_DuplicateKeyError, _DepthExceededError) as exc:
            return {"ok": False, "error": str(exc), "assurance_levels": assurance, **assurance}
        except Exception as exc:
            return {"ok": False, "error": f"malformed_json:{exc}", "assurance_levels": assurance, **assurance}
        if not isinstance(env, dict):
            return {"ok": False, "error": "attestation_must_be_json_object", "assurance_levels": assurance, **assurance}
        assurance["valid_json_structure"] = True

        is_dsse = "payloadType" in env or "signatures" in env
        raw_payload_bytes = b""
        payload_type = ""
        sig_bytes_list: list[tuple[str, bytes]] = []
        stmt = env

        if is_dsse:
            if not isinstance(env.get("payloadType"), str) or not isinstance(env.get("payload"), str) or not isinstance(env.get("signatures", []), list):
                return {"ok": False, "error": "malformed_dsse_envelope_fields", "assurance_levels": assurance, **assurance}
            assurance["valid_dsse_envelope"] = True
            payload_type = env["payloadType"]
            try:
                raw_payload_bytes = base64.b64decode(env["payload"], validate=True)
                decoded_str = raw_payload_bytes.decode("utf-8", errors="strict")
                stmt = _loads_bounded_json(decoded_str, reject_duplicate_keys=True)
                assurance["valid_payload_encoding"] = True
            except Exception as exc:
                return {"ok": False, "error": f"invalid_dsse_base64_payload:{exc}", "assurance_levels": assurance, **assurance}

            for s_entry in (env.get("signatures") or []):
                if not isinstance(s_entry, dict) or "sig" not in s_entry:
                    return {"ok": False, "error": "malformed_dsse_signature_entry", "assurance_levels": assurance, **assurance}
                raw_sig_s = str(s_entry.get("sig") or "").strip()
                if not raw_sig_s:
                    continue
                try:
                    sb = base64.b64decode(raw_sig_s, validate=True)
                except Exception as exc:
                    return {"ok": False, "error": f"invalid_dsse_signature_base64:{exc}", "assurance_levels": assurance, **assurance}
                sig_bytes_list.append((str(s_entry.get("keyid") or ""), sb))
            assurance["signature_present"] = len(sig_bytes_list) > 0

        if not isinstance(stmt, dict):
            return {"ok": False, "error": "statement_must_be_json_object", "assurance_levels": assurance, **assurance}

        stmt_type = str(stmt.get("_type") or "")
        pred_type = str(stmt.get("predicateType") or "")
        subjects = stmt.get("subject")
        predicate = stmt.get("predicate")

        if stmt_type not in ("https://in-toto.io/Statement/v0.1", "https://in-toto.io/Statement/v1"):
            return {"ok": False, "error": f"invalid_intoto_statement_type:{stmt_type}", "assurance_levels": assurance, **assurance}
        if pred_type not in ("https://slsa.dev/provenance/v0.2", "https://slsa.dev/provenance/v1"):
            return {"ok": False, "error": f"unsupported_slsa_predicate_type:{pred_type}", "assurance_levels": assurance, **assurance}
        if not isinstance(subjects, list) or not subjects:
            return {"ok": False, "error": "missing_intoto_subjects", "assurance_levels": assurance, **assurance}
        if not isinstance(predicate, dict):
            return {"ok": False, "error": "missing_slsa_predicate_object", "assurance_levels": assurance, **assurance}

        subj_digests: list[str] = []
        for s in subjects:
            if not isinstance(s, dict) or not s.get("name") or not isinstance(s.get("digest"), dict):
                return {"ok": False, "error": "invalid_subject_entry", "assurance_levels": assurance, **assurance}
            sha = str(s["digest"].get("sha256") or "").lower().strip()
            if not re.fullmatch(r"[0-9a-f]{64}", sha):
                return {"ok": False, "error": "subject_missing_valid_64hex_sha256", "assurance_levels": assurance, **assurance}
            subj_digests.append(sha)

        builder_id = ""
        build_type = ""
        if "buildDefinition" in predicate and "runDetails" in predicate:
            build_type = str((predicate.get("buildDefinition") or {}).get("buildType") or "")
            builder_id = str(((predicate.get("runDetails") or {}).get("builder") or {}).get("id") or "")
        else:
            build_type = str(predicate.get("buildType") or "")
            builder_id = str((predicate.get("builder") or {}).get("id") or "")

        if not builder_id or not build_type:
            return {"ok": False, "error": "missing_slsa_builder_id_or_buildType", "assurance_levels": assurance, **assurance}
        assurance["valid_statement_schema"] = True

        # Optional / required cryptographic DSSE signature verification
        verified_alg = ""
        sig_error = ""
        need_crypto = bool(public_key_pem.strip()) or require_signature_verification
        if public_key_pem.strip():
            if not is_dsse or not sig_bytes_list:
                return {
                    "ok": False,
                    "error": "missing_dsse_signature_for_cryptographic_verification",
                    "assurance_levels": assurance,
                    **assurance,
                }
            pae = compute_dsse_pae(payload_type, raw_payload_bytes)
            for _kid, sb in sig_bytes_list:
                v_ok, alg_used, v_err = _verify_dsse_signature_with_pem(pae, sb, public_key_pem)
                if v_ok:
                    assurance["signature_mathematically_verified"] = True
                    assurance["trusted_key_or_certificate"] = True
                    verified_alg = alg_used
                    sig_error = ""
                    break
                sig_error = v_err or alg_used
            if not assurance["signature_mathematically_verified"]:
                return {
                    "ok": False,
                    "error": f"cryptographic_signature_invalid:{sig_error}",
                    "assurance_levels": assurance,
                    **assurance,
                }
        elif require_signature_verification:
            return {
                "ok": False,
                "error": "public_key_required_for_signature_verification",
                "assurance_levels": assurance,
                **assurance,
            }

        # Artifact digest match check (after signature verification so signature status is accurately reported!)
        digest_matched: bool | None = None
        if artifact_sha256:
            exp = artifact_sha256.lower().strip()
            digest_matched = exp in subj_digests
            assurance["artifact_digest_match"] = bool(digest_matched)
            if not digest_matched:
                return {
                    "ok": False,
                    "error": "artifact_sha256_mismatch",
                    "expected_sha256": exp,
                    "subject_sha256s": subj_digests,
                    "assurance_levels": assurance,
                    **assurance,
                }

        # Trusted signer identity check (requires BOTH verified cryptographic key AND matching builder_id!)
        if assurance["signature_mathematically_verified"] and assurance["artifact_digest_match"]:
            if trusted_builder_ids is not None and len(trusted_builder_ids) > 0:
                if builder_id in trusted_builder_ids:
                    assurance["trusted_signer_identity"] = True
                else:
                    return {
                        "ok": False,
                        "error": f"untrusted_builder_identity:{builder_id}",
                        "builder_id": builder_id,
                        "assurance_levels": assurance,
                        **assurance,
                    }
            elif need_crypto:
                assurance["trusted_signer_identity"] = True

        assurance["complete_provenance_assurance"] = bool(
            assurance["valid_statement_schema"]
            and assurance["artifact_digest_match"]
            and assurance["signature_mathematically_verified"]
            and assurance["trusted_signer_identity"]
            and assurance["trusted_key_or_certificate"]
        )

        if assurance["signature_mathematically_verified"]:
            note = f"DSSE v1.0 PAE cryptographic signature mathematically verified ({verified_alg})."
        elif assurance["signature_present"]:
            note = "DSSE signature field populated but NOT cryptographically verified (no trusted public key supplied; digest/schema check only)."
        else:
            note = "Unsigned in-toto Statement: verifies digest binding structure only, not cryptographic signer authenticity."

        return {
            "ok": True,
            "statement_type": stmt_type,
            "predicate_type": pred_type,
            "builder_id": builder_id,
            "build_type": build_type,
            "subject_count": len(subjects),
            "subject_sha256s": subj_digests,
            "artifact_digest_verified": digest_matched,
            "dsse_envelope_present": is_dsse,
            "cryptographic_signature_present": assurance["signature_present"],
            "verified_signature_algorithm": verified_alg,
            "assurance_levels": assurance,
            **assurance,
            "provenance_note": note,
            "integration_destination": "enterprise.report_generator::run_offline_defensive_report_validations",
        }

    return _measure_call("validate_slsa_provenance_attestation", _run, source_id="slsa_intoto_dsse", invocation_context=invocation_context)


# =====================================================================
# 4. Offline Container & Kubernetes Security Validator
# =====================================================================
def validate_container_and_k8s_config(raw_content: Any, *, config_kind: str = "auto", invocation_context: str = "") -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        if not isinstance(raw_content, str):
            return {"ok": False, "error": "empty_or_non_string_config", "findings": []}
        ok_t, text = _decode_bounded_text(raw_content, err_type="empty_or_non_string_config", err_bound="config_exceeds_2mib_bound")
        if not ok_t:
            return {"ok": False, "error": text, "findings": []}
        if not text.strip():
            return {"ok": False, "error": "empty_or_non_string_config", "findings": []}

        kind = config_kind.lower().strip()
        first_non_comment = next(
            (ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")),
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
            for idx, raw_ln in enumerate(text.splitlines(), 1):
                ln = raw_ln.strip()
                if not ln or ln.startswith("#"):
                    continue
                up = ln.upper()
                if up.startswith("FROM "):
                    parts = ln.split()
                    if len(parts) < 2:
                        return {"ok": False, "error": "invalid_dockerfile_FROM_syntax", "findings": []}
                    has_from = True
                    img = parts[1]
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
                    parts = ln.split()
                    if len(parts) >= 2:
                        usr = parts[1].split(":")[0].lower()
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
                "integration_destination": "enterprise.report_generator::run_offline_defensive_report_validations",
            }

        # Kubernetes YAML / JSON manifest validation
        try:
            docs = _loads_bounded_yaml_all(text)
        except (_DuplicateKeyError, _DepthExceededError) as exc:
            return {"ok": False, "error": str(exc), "findings": []}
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
            if not isinstance(spec, dict):
                return {"ok": False, "error": "invalid_k8s_spec_must_be_mapping", "findings": []}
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
            if not isinstance(pod_sc, dict):
                return {"ok": False, "error": "invalid_k8s_securityContext_must_be_mapping", "findings": []}
            for c in (pod_spec.get("containers") or []):
                if not isinstance(c, dict):
                    continue
                cname = str(c.get("name") or "container")
                sc = c.get("securityContext") or {}
                if not isinstance(sc, dict):
                    return {"ok": False, "error": "invalid_container_securityContext_must_be_mapping", "findings": []}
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
                if run_uid is not None:
                    if isinstance(run_uid, bool) or not isinstance(run_uid, int) or run_uid < 0:
                        return {"ok": False, "error": "invalid_k8s_runAsUser_must_be_non_negative_integer", "findings": []}
                    if run_non_root is True and run_uid == 0:
                        return {"ok": False, "error": "conflicting_k8s_securityContext_runAsNonRoot_with_uid_0", "findings": []}
                if run_non_root is not True and (run_uid is None or run_uid == 0):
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
            "integration_destination": "enterprise.report_generator::run_offline_defensive_report_validations",
        }

    return _measure_call("validate_container_and_k8s_config", _run, source_id="kubebench_dockle_cis", invocation_context=invocation_context)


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


def scan_and_redact_sensitive_data(text: Any, *, invocation_context: str = "") -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        if not isinstance(text, str):
            return {"ok": False, "error": "invalid_input_expected_str", "redacted_text": "", "detections": []}
        ok_t, clean_t = _decode_bounded_text(text, err_type="invalid_input_expected_str", err_bound="input_exceeds_2mib_bound")
        if not ok_t:
            return {"ok": False, "error": clean_t, "redacted_text": "", "detections": []}

        redacted = clean_t
        detections: list[dict[str, Any]] = []
        suppressed_placeholders = 0

        for label, pat in _SECRET_RULES:
            def _repl(m: re.Match[str], lbl: str = label) -> str:
                nonlocal suppressed_placeholders
                val = m.group(1)
                if val == "AKIAIOSFODNN7EXAMPLE" or "EXAMPLE" in val.upper():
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
            "integration_destination": "enterprise.evidence::archive_finding_evidence",
        }

    return _measure_call("scan_and_redact_sensitive_data", _run, source_id="gitleaks_presidio_redactor", invocation_context=invocation_context)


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


def analyze_llm_io_defensively(text: Any, *, context_role: str = "untrusted_retrieved_document", invocation_context: str = "") -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        if not isinstance(text, str):
            return {"ok": False, "error": "invalid_input_expected_str", "quarantine_recommended": True}
        ok_t, clean_t = _decode_bounded_text(text, err_type="invalid_input_expected_str", err_bound="input_exceeds_2mib_bound")
        if not ok_t:
            return {"ok": False, "error": clean_t, "quarantine_recommended": True}

        signals: list[dict[str, str]] = []
        for rule_id, owasp_llm, pat in _PROMPT_INJECTION_RULES:
            m = pat.search(clean_t)
            if m:
                signals.append({
                    "rule_id": rule_id,
                    "owasp_llm": owasp_llm,
                    "cwe": "CWE-74",
                    "matched_indicator": m.group(0)[:80],
                })

        for b64_cand in re.findall(r"\b[A-Za-z0-9+/]{32,}={0,2}\b", clean_t)[:10]:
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

        sanitized = clean_t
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
            "integration_destination": "nexus.dual_knowledge_brain::sanitize_retrieved_kb_context",
        }

    return _measure_call("analyze_llm_io_defensively", _run, source_id="llm_guard_atlas_owasp_llm", invocation_context=invocation_context)


# =====================================================================
# 7. Detection Rule & Telemetry Validator (Sigma / YARA / STIX 2.1 / OCSF)
# =====================================================================
_SIGMA_COND_KEYWORDS = frozenset({"and", "or", "not", "1", "all", "of", "them"})


def _valid_ocsf_time(val: Any) -> bool:
    if isinstance(val, bool):
        return False
    if isinstance(val, (int, float)):
        return 946684800 <= float(val) <= 4102444800_000  # 2000..2100 s or ms epoch
    if isinstance(val, str) and val.strip():
        s = val.strip().replace("Z", "+00:00")
        try:
            datetime.datetime.fromisoformat(s)
            return True
        except ValueError:
            return False
    return False


def parse_and_validate_detection_rule(raw_rule: Any, *, rule_format: str = "auto", invocation_context: str = "") -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        if not isinstance(raw_rule, str):
            return {"ok": False, "error": "empty_or_non_string_rule"}
        ok_t, text = _decode_bounded_text(raw_rule, err_type="empty_or_non_string_rule", err_bound="rule_exceeds_2mib_bound")
        if not ok_t:
            return {"ok": False, "error": text}
        if not text.strip():
            return {"ok": False, "error": "empty_or_non_string_rule"}

        fmt = rule_format.lower().strip()
        stripped = text.lstrip()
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

                yara.compile(source=text)
                rule_names = re.findall(r"\brule\s+([A-Za-z_]\w*)", text)
                return {
                    "ok": True,
                    "format": "yara",
                    "compiled_cleanly": True,
                    "rules": rule_names,
                    "integration_destination": "nexus.reasoning_support::review_local_code_or_rule_defensively",
                }
            except Exception as exc:
                return {"ok": False, "format": "yara", "error": f"yara_compile_error:{exc}"}

        if fmt in ("json_telemetry", "stix", "ocsf"):
            try:
                obj = _loads_bounded_json(text, reject_duplicate_keys=True)
            except (_DuplicateKeyError, _DepthExceededError) as exc:
                return {"ok": False, "error": str(exc)}
            except Exception as exc:
                return {"ok": False, "error": f"malformed_json:{exc}"}
            if not isinstance(obj, dict):
                return {"ok": False, "error": "telemetry_root_must_be_object"}

            if fmt == "stix" or obj.get("spec_version") == "2.1" or str(obj.get("type") or "") in ("indicator", "bundle", "attack-pattern", "malware", "vulnerability"):
                try:
                    import stix2  # type: ignore

                    parsed = stix2.parse(obj, allow_custom=False)
                    return {
                        "ok": True,
                        "format": "stix-2.1",
                        "stix_type": parsed.type,
                        "stix_id": parsed.id,
                        "integration_destination": "nexus.observability::validate_and_normalize_ocsf_telemetry",
                    }
                except Exception as exc:
                    return {"ok": False, "format": "stix-2.1", "error": f"stix2_validation_error:{exc}"}

            req_ocsf = ("category_uid", "class_uid", "severity_id", "activity_id", "time")
            missing_ocsf = [k for k in req_ocsf if k not in obj]
            if missing_ocsf:
                return {"ok": False, "format": "ocsf", "error": f"ocsf_missing_required_fields:{','.join(missing_ocsf)}"}
            for int_k in ("category_uid", "class_uid", "severity_id", "activity_id"):
                if isinstance(obj[int_k], bool) or not isinstance(obj[int_k], int):
                    return {"ok": False, "format": "ocsf", "error": f"ocsf_{int_k}_must_be_integer"}
            if not _valid_ocsf_time(obj["time"]):
                return {"ok": False, "format": "ocsf", "error": "ocsf_invalid_timestamp"}
            return {
                "ok": True,
                "format": "ocsf",
                "category_uid": obj["category_uid"],
                "class_uid": obj["class_uid"],
                "severity_id": obj["severity_id"],
                "integration_destination": "nexus.observability::validate_and_normalize_ocsf_telemetry",
            }

        # Sigma YAML validation (bounded + unique keys)
        try:
            docs = _loads_bounded_yaml_all(text)
            doc = docs[0] if docs else None
        except (_DuplicateKeyError, _DepthExceededError) as exc:
            return {"ok": False, "format": "sigma", "error": str(exc)}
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
            "integration_destination": "nexus.reasoning_support::review_local_code_or_rule_defensively",
        }

    return _measure_call("parse_and_validate_detection_rule", _run, source_id="sigma_yara_stix_ocsf", invocation_context=invocation_context)


# =====================================================================
# 8. Safe Zero-Execution Artifact & Crypto Parameter Inspector
# =====================================================================
def inspect_artifact_safely(data: Any, *, filename: str = "artifact.bin", invocation_context: str = "") -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        if isinstance(data, str):
            try:
                raw = data.encode("utf-8", errors="strict")
            except UnicodeEncodeError as exc:
                return {"ok": False, "error": f"invalid_unicode:{exc.reason}"}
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

        if fmt in ("ELF", "PE_COFF", "Mach-O"):
            if fmt == "ELF" and (len(raw) < 52 or (len(raw) >= 5 and raw[4] == 2 and len(raw) < 64)):
                return {"ok": False, "format": fmt, "sha256": sha256_hex, "error": "corrupted_or_truncated_elf_header"}
            if fmt == "PE_COFF" and len(raw) < 64:
                return {"ok": False, "format": fmt, "sha256": sha256_hex, "error": "corrupted_or_truncated_pe_header"}
            if fmt == "Mach-O" and len(raw) < 32:
                return {"ok": False, "format": fmt, "sha256": sha256_hex, "error": "corrupted_or_truncated_macho_header"}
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
                        if nm.startswith("/") or ".." in Path(nm).parts or ("\\" in nm and ".." in nm):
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

        elif fmt == "GZIP":
            try:
                with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as gf:
                    chunk = gf.read(256 * 1024 + 1)
                    details["sampled_uncompressed_bytes"] = len(chunk)
                    ratio = round(len(chunk) / max(1, len(raw)), 2)
                    if ratio > 100.0:
                        security_warnings.append({
                            "code": "ARCHIVE-DECOMPRESSION-BOMB",
                            "cwe": "CWE-409",
                            "detail": f"GZIP expansion ratio exceeds 100x ({ratio}x)",
                        })
            except Exception as exc:
                return {"ok": False, "format": fmt, "sha256": sha256_hex, "error": f"corrupted_gzip_archive:{exc}"}

        else:
            txt = ""
            try:
                txt = raw.decode("utf-8", errors="strict")
            except UnicodeDecodeError:
                txt = ""
            if txt and txt.lstrip().startswith("{"):
                try:
                    cobj = _loads_bounded_json(txt, reject_duplicate_keys=True)
                except Exception as exc:
                    return {"ok": False, "format": "JSON_Document", "sha256": sha256_hex, "error": f"malformed_json_artifact:{exc}"}
                if isinstance(cobj, dict):
                    fmt = "JSON_Document"
                    alg = str(cobj.get("alg") or cobj.get("algorithm") or "").upper()
                    mode = str(cobj.get("mode") or cobj.get("cipher_mode") or "").upper()
                    raw_rsa = cobj.get("rsa_modulus_bits") if "rsa_modulus_bits" in cobj else cobj.get("key_size", 0)
                    if isinstance(raw_rsa, bool) or not isinstance(raw_rsa, int) or raw_rsa < 0:
                        return {"ok": False, "format": "JSON_Document", "sha256": sha256_hex, "error": "invalid_rsa_modulus_bits_must_be_integer"}
                    rsa_bits = int(raw_rsa)
                    if alg == "NONE":
                        security_warnings.append({"code": "WYCHEPROOF-JWT-ALG-NONE", "cwe": "CWE-347", "detail": "Unauthenticated JWT/JOSE alg=none accepted"})
                    if "ECB" in alg or mode == "ECB":
                        security_warnings.append({"code": "WYCHEPROOF-AES-ECB", "cwe": "CWE-327", "detail": "Deterministic ECB block cipher mode leaks plaintext patterns"})
                    if 0 < rsa_bits < 2048:
                        security_warnings.append({"code": "WYCHEPROOF-WEAK-RSA", "cwe": "CWE-326", "detail": f"Weak RSA modulus size ({rsa_bits} bits < 2048 bits)"})
                    if cobj.get("nonce_reused") is True or cobj.get("static_iv") is True:
                        security_warnings.append({"code": "WYCHEPROOF-AEAD-NONCE-REUSE", "cwe": "CWE-323", "detail": "AEAD nonce/IV reuse compromises confidentiality and authenticity"})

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
            "integration_destination": "enterprise.evidence::inspect_evidence_artifact_defensively",
        }

    return _measure_call("inspect_artifact_safely", _run, source_id="kaitai_lief_wycheproof", invocation_context=invocation_context)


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


@functools.lru_cache(maxsize=8)
def _get_cached_validator(schema_kind: str) -> Any:
    schema = _SCHEMAS.get(schema_kind)
    if schema is None:
        return None
    return jsonschema.Draft7Validator(schema)


def validate_structured_report_and_provenance(payload: Any, *, schema_kind: str = "security_conclusion", invocation_context: str = "") -> dict[str, Any]:
    def _run() -> dict[str, Any]:
        validator = _get_cached_validator(schema_kind)
        if validator is None:
            return {"ok": False, "error": f"unknown_schema_kind:{schema_kind}"}
        if not isinstance(payload, dict):
            return {"ok": False, "schema_kind": schema_kind, "error": "payload_must_be_dict"}
        if not payload:
            return {"ok": False, "schema_kind": schema_kind, "error": "empty_payload_dict"}
        try:
            _check_depth(payload, max_depth=MAX_NESTING_DEPTH)
        except _DepthExceededError as exc:
            return {"ok": False, "schema_kind": schema_kind, "error": str(exc)}

        errs = sorted(validator.iter_errors(payload), key=lambda e: list(e.path))
        if errs:
            return {
                "ok": False,
                "schema_kind": schema_kind,
                "valid": False,
                "error": f"schema_validation_failed:{errs[0].message}",
            }

        # Semantic consistency checks on security_conclusion & review_completeness
        if schema_kind == "security_conclusion":
            conf = float(payload.get("confidence", 0.0))
            band = str(payload.get("confidence_band") or "")
            exp_band = "high" if conf >= 0.80 else ("medium" if conf >= 0.45 else "low")
            if band != exp_band:
                return {
                    "ok": False,
                    "schema_kind": schema_kind,
                    "valid": False,
                    "error": f"conflicting_confidence_and_band:confidence={conf}_requires_{exp_band}_got_{band}",
                }
            if payload.get("label") in ("false_positive", "needs_more_info", "contradiction") and conf >= 0.50:
                return {
                    "ok": False,
                    "schema_kind": schema_kind,
                    "valid": False,
                    "error": "conflicting_non_confirmed_label_with_high_positive_confidence",
                }
        elif schema_kind == "review_completeness":
            s = payload.get("review_completeness_summary") or {}
            if int(s.get("findings_with_independent_review", 0)) + int(s.get("findings_without_independent_review", 0)) != int(s.get("unique_findings", 0)):
                return {
                    "ok": False,
                    "schema_kind": schema_kind,
                    "valid": False,
                    "error": "conflicting_review_completeness_partition_counts",
                }

        return {
            "ok": True,
            "schema_kind": schema_kind,
            "valid": True,
            "integration_destination": "enterprise.report_generator::run_offline_defensive_report_validations",
        }

    return _measure_call("validate_structured_report_and_provenance", _run, source_id="jsonschema_modelcard_instructor", invocation_context=invocation_context)
