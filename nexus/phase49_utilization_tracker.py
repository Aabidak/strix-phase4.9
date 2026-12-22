#!/usr/bin/env python3
"""
STRIX Phase 4.9 / 4.9.1 — 17-State Repository Utilization, Evidence-Backed Integration
Mechanism Classifier, 12-State Lightweight Defensive Utilization Telemetry & Read-Only
Dashboard Telemetry Aggregator (`$STRIX_CTF_HOME/nexus/phase49_utilization_tracker.py`).

Enforces Phase 4.9.1 Sections 5, 7, 8, 9, 16, and 24 strict truth rules:
  - Separates direct upstream library imports from CLI binaries, schemas, data, rules,
    adapted algorithms, independently implemented equivalents, and documentation-derived concepts.
  - Strictly separates controlled-evaluation telemetry (`logs/phase49_controlled_utilization.jsonl`)
    from genuine production invocation telemetry (`logs/phase49_production_utilization.jsonl`).
  - Never records raw secrets, sensitive prompts, credentials, or customer evidence.
  - Never equates non-empty metadata columns with 100% immutable provenance quality.
"""
from __future__ import annotations

import ast
import datetime
import json
import fcntl
import os
import sqlite3
import sys
import tempfile
import threading
from collections import Counter, OrderedDict
from pathlib import Path
from typing import Any

STRIX_ROOT = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent.parent)))
DUAL_KB_DB = STRIX_ROOT / "external_knowledge" / "dual_kb_index.db"
STRIX_KB_DB = STRIX_ROOT / "knowledge-base" / "strix_kb.db"
RESEARCH_P49 = STRIX_ROOT / "research" / "phase49"
MANIFESTS_DIR = RESEARCH_P49 / "manifests"

_ENV_CTRL_LOG = str(os.environ.get("STRIX_P49_CONTROLLED_LOG", "")).strip()
CONTROLLED_TELEMETRY_LOG = Path(_ENV_CTRL_LOG) if _ENV_CTRL_LOG else (STRIX_ROOT / "logs" / "phase49_controlled_utilization.jsonl")
PRODUCTION_TELEMETRY_LOG = STRIX_ROOT / "logs" / "phase49_production_utilization.jsonl"
_TELEMETRY_LOCK = threading.Lock()
_CACHE_STATE_LOCK = threading.Lock()
_IMPORTED_COMPONENTS: set[str] = set()

UTILIZATION_17_STATES = (
    "discovered",
    "evaluated",
    "cloned",
    "source_inspected",
    "architecture_understood",
    "selected",
    "installed",
    "indexed",
    "mapped",
    "functionally_tested",
    "integrated",
    "retrieved",
    "consumed_by_controlled_evaluation",
    "production_utilization_observed",
    "reference_only",
    "rejected",
    "unavailable",
)

TELEMETRY_12_STATES = (
    "function_available",
    "function_imported",
    "function_invoked",
    "function_completed",
    "function_failed",
    "output_validated",
    "knowledge_retrieved",
    "knowledge_supplied_as_context",
    "knowledge_explicitly_cited",
    "knowledge_used_by_controlled_evaluation",
    "production_utilization_observed",
    "production_utilization_unknown",
)

DASHBOARD_10_INTEGRATION_STATES = (
    "available",
    "connected",
    "test_only",
    "locally_validated",
    "production_utilization_observed",
    "production_utilization_unknown",
    "disconnected",
    "failed",
    "deferred",
    "reference_only",
)

NINE_DEFENSIVE_COMPONENTS: tuple[str, ...] = (
    "analyze_python_source_defensively",
    "parse_and_validate_sbom",
    "validate_slsa_provenance_attestation",
    "validate_container_and_k8s_config",
    "scan_and_redact_sensitive_data",
    "analyze_llm_io_defensively",
    "parse_and_validate_detection_rule",
    "inspect_artifact_safely",
    "validate_structured_report_and_provenance",
)

# Traceable mapping of integrated repositories -> exact STRIX destination modules, mechanism & evidence
INTEGRATION_DESTINATIONS_BY_URL: dict[str, dict[str, str]] = {
    "https://github.com/protectai/llm-guard": {
        "strix_component": "nexus/phase49_defensive_integrations.py::analyze_llm_io_defensively",
        "connected_consumers": "nexus/dual_knowledge_brain.py, nexus/phase49_knowledge_ingestor.py",
        "integration_mechanism": "independently_implemented_equivalent",
        "evidence": "Regex + base64 untrusted-directive scanner in analyze_llm_io_defensively() (no llm_guard package import or Transformer model weights).",
        "purpose": "Input/output prompt-injection & markdown exfiltration quarantine on untrusted KB/RAG context",
    },
    "https://github.com/mitre-atlas/atlas-data": {
        "strix_component": "nexus/phase49_knowledge_ingestor.py + nexus/phase49_defensive_integrations.py",
        "connected_consumers": "external_knowledge/dual_kb_index.db, nexus/dual_knowledge_brain.py",
        "integration_mechanism": "upstream_data",
        "evidence": "Direct YAML ingestion of dist/ATLAS.yaml (221 tactics, techniques, mitigations) + AML.T0051/T0054 guardrail rules.",
        "purpose": "221 MITRE ATLAS AI tactics/techniques/mitigations indexed + AML.T0051/T0054 guardrail rules",
    },
    "https://github.com/microsoft/presidio": {
        "strix_component": "nexus/phase49_defensive_integrations.py::scan_and_redact_sensitive_data",
        "connected_consumers": "enterprise/evidence.py::archive_finding_evidence",
        "integration_mechanism": "adapted_algorithms",
        "evidence": "Adapted Luhn credit-card checksum + RFC 2606 domain-suppression recognizer logic (no presidio_analyzer import).",
        "purpose": "PII & Luhn-verified credit-card / email redaction with RFC 2606 example suppression",
    },
    "https://github.com/tensorflow/model-card-toolkit": {
        "strix_component": "nexus/phase49_defensive_integrations.py::validate_structured_report_and_provenance",
        "connected_consumers": "enterprise/report_generator.py::run_offline_defensive_report_validations",
        "integration_mechanism": "upstream_schemas",
        "evidence": "Adapted model_card.schema.json required-section structure validated via jsonschema.",
        "purpose": "JSON-Schema validation for AI model limitation and evaluation boundary disclosures",
    },
    "https://github.com/owasp/software-component-verification-standard": {
        "strix_component": "nexus/phase49_defensive_integrations.py::parse_and_validate_sbom",
        "connected_consumers": "enterprise/report_generator.py, external_knowledge/dual_kb_index.db",
        "integration_mechanism": "upstream_data",
        "evidence": "Ingested OWASP_SCVS-1.0.json V1-V6 controls into Dual-KB + hash/license completeness ratio in parse_and_validate_sbom().",
        "purpose": "OWASP SCVS V1-V6 component completeness scoring & VEX reachability gating",
    },
    "https://github.com/cyclonedx/specification": {
        "strix_component": "nexus/phase49_defensive_integrations.py::parse_and_validate_sbom",
        "connected_consumers": "enterprise/report_generator.py::run_offline_defensive_report_validations",
        "integration_mechanism": "upstream_schemas",
        "evidence": "Loads local cloned schema/bom-1.4..1.6.schema.json into cached schema checker in parse_and_validate_sbom().",
        "purpose": "CycloneDX 1.4-1.6 JSON BOM schema validation, PURL inventory & VEX state extraction",
    },
    "https://github.com/spdx/spdx-spec": {
        "strix_component": "nexus/phase49_defensive_integrations.py::parse_and_validate_sbom",
        "connected_consumers": "enterprise/report_generator.py::run_offline_defensive_report_validations",
        "integration_mechanism": "upstream_schemas",
        "evidence": "Loads local cloned schemas/spdx-schema.json structure & validates SPDX-2.2/2.3 package checksums/licenses.",
        "purpose": "SPDX 2.2/2.3 JSON SBOM header, package checksum & license validation",
    },
    "https://github.com/ossf/security-baseline": {
        "strix_component": "nexus/phase49_knowledge_ingestor.py + nexus/phase49_reference_methodologies.py",
        "connected_consumers": "external_knowledge/dual_kb_index.db, nexus/methodology_catalog.py",
        "integration_mechanism": "upstream_data",
        "evidence": "Direct YAML ingestion of baseline/*.yaml OSPS controls into Dual-KB & REF-P49-SC-011.",
        "purpose": "OpenSSF OSPS repository, branch protection & release signing baseline controls",
    },
    "https://github.com/pycqa/bandit": {
        "strix_component": "nexus/phase49_defensive_integrations.py::analyze_python_source_defensively",
        "connected_consumers": "nexus/reasoning_support.py::review_local_code_or_rule_defensively",
        "integration_mechanism": "installed_upstream_cli",
        "evidence": "Upstream CLI installed at ~/.local/bin/bandit; 21 plugin docstrings indexed in Dual-KB; inline AST visitor implements equivalent B105/B301/B306/B307/B324/B501/B506/B602/B605/B608 checks via stdlib ast.",
        "purpose": "Python AST secure-code analysis (CWE-78, CWE-89, CWE-95, CWE-295, CWE-327, CWE-377, CWE-502, CWE-798)",
    },
    "https://github.com/gitleaks/gitleaks": {
        "strix_component": "nexus/phase49_defensive_integrations.py::scan_and_redact_sensitive_data",
        "connected_consumers": "enterprise/evidence.py::archive_finding_evidence",
        "integration_mechanism": "installed_upstream_cli",
        "evidence": "Upstream CLI installed at /usr/bin/gitleaks; Go rule definitions indexed in Dual-KB; Python regex/entropy redactor implements equivalent prefix patterns.",
        "purpose": "High-signal credential prefix rules & SHA-256 masked secret redaction",
    },
    "https://github.com/slsa-framework/slsa": {
        "strix_component": "nexus/phase49_defensive_integrations.py::validate_slsa_provenance_attestation",
        "connected_consumers": "enterprise/report_generator.py::run_offline_defensive_report_validations",
        "integration_mechanism": "independently_implemented_equivalent",
        "evidence": "Python SLSA v0.2/v1.0 predicate, builder.id, subject digest, and DSSE PAE cryptographic signature verifier using python-cryptography.",
        "purpose": "SLSA v0.2/v1.0 buildDefinition/builder, subject SHA-256 digest & DSSE signature verification",
    },
    "https://github.com/in-toto/in-toto": {
        "strix_component": "nexus/phase49_defensive_integrations.py::validate_slsa_provenance_attestation",
        "connected_consumers": "enterprise/report_generator.py::run_offline_defensive_report_validations",
        "integration_mechanism": "independently_implemented_equivalent",
        "evidence": "Python implementation of in-toto Statement v0.1/v1 & DSSE v1.0 PAE signature verification (no in_toto runtime import).",
        "purpose": "in-toto Statement v0.1/v1 & DSSE v1.0 PAE cryptographic signature validation",
    },
    "https://github.com/aquasecurity/kube-bench": {
        "strix_component": "nexus/phase49_defensive_integrations.py::validate_container_and_k8s_config",
        "connected_consumers": "enterprise/report_generator.py::run_offline_defensive_report_validations",
        "integration_mechanism": "upstream_rule_definitions",
        "evidence": "Ingested cfg/cis-1.8/*.yaml CIS checks into Dual-KB + Python PodSpec/RBAC manifest validator for CIS-K8S-5.1.3/5.2.1..5.2.6.",
        "purpose": "Offline CIS Kubernetes v1.8 PodSpec & RBAC wildcard security validation",
    },
    "https://github.com/goodwithtech/dockle": {
        "strix_component": "nexus/phase49_defensive_integrations.py::validate_container_and_k8s_config",
        "connected_consumers": "enterprise/report_generator.py::run_offline_defensive_report_validations",
        "integration_mechanism": "independently_implemented_equivalent",
        "evidence": "Python offline Dockerfile analyzer implementing CIS-DI-0001/0006/0010 & DL3007/DL3020/DL4006 checks.",
        "purpose": "CIS Docker Benchmark non-root USER, HEALTHCHECK & ENV secret layer checks",
    },
    "https://github.com/sigmahq/sigma": {
        "strix_component": "nexus/phase49_knowledge_ingestor.py + nexus/phase49_defensive_integrations.py",
        "connected_consumers": "external_knowledge/dual_kb_index.db, nexus/reasoning_support.py",
        "integration_mechanism": "upstream_rule_definitions",
        "evidence": "35 upstream Sigma YAML rules (rules/web, rules/cloud) parsed and indexed into Dual-KB (DRL-1.1 non-redistributable flag enforced).",
        "purpose": "Defensive web/cloud Sigma rule indexing & ATT&CK crosswalks",
    },
    "https://github.com/ocsf/ocsf-schema": {
        "strix_component": "nexus/phase49_defensive_integrations.py::parse_and_validate_detection_rule",
        "connected_consumers": "nexus/observability.py::validate_and_normalize_ocsf_telemetry",
        "integration_mechanism": "upstream_schemas",
        "evidence": "Ingested categories.json into Dual-KB + OCSF finding schema & timestamp validator wired into nexus/observability.py.",
        "purpose": "OCSF security finding event category_uid/class_uid/severity_id/time validation",
    },
    "https://github.com/oasis-open/cti-python-stix2": {
        "strix_component": "nexus/phase49_defensive_integrations.py::parse_and_validate_detection_rule",
        "connected_consumers": "nexus/observability.py::validate_and_normalize_ocsf_telemetry",
        "integration_mechanism": "direct_upstream_library_import",
        "evidence": "Direct Python `import stix2` calling `stix2.parse(obj, allow_custom=False)`.",
        "purpose": "Strict OASIS STIX 2.1 indicator/bundle validation via installed stix2 library",
    },
    "https://github.com/kaitai-io/kaitai_struct_formats": {
        "strix_component": "nexus/phase49_defensive_integrations.py::inspect_artifact_safely",
        "connected_consumers": "enterprise/evidence.py::inspect_evidence_artifact_defensively",
        "integration_mechanism": "upstream_rule_definitions",
        "evidence": "18 upstream .ksy format specifications parsed into Dual-KB with per-file SPDX license tracking + magic-byte recognition.",
        "purpose": "Zero-execution magic/binary format recognition & .ksy format catalog",
    },
    "https://github.com/lief-project/lief": {
        "strix_component": "nexus/phase49_defensive_integrations.py::inspect_artifact_safely",
        "connected_consumers": "enterprise/evidence.py::inspect_evidence_artifact_defensively",
        "integration_mechanism": "direct_upstream_library_import",
        "evidence": "Direct lazy Python `import lief` calling `lief.parse(raw)` in memory without binary execution.",
        "purpose": "In-memory ELF/PE/Mach-O header & NX/PIE mitigation extraction via installed lief",
    },
    "https://github.com/c2sp/wycheproof": {
        "strix_component": "nexus/phase49_defensive_integrations.py::inspect_artifact_safely",
        "connected_consumers": "enterprise/evidence.py::inspect_evidence_artifact_defensively",
        "integration_mechanism": "independently_implemented_equivalent",
        "evidence": "15 upstream doc/*.md vector guides indexed in Dual-KB + Python JSON crypto-parameter auditor (alg=none, ECB, RSA<2048, AEAD nonce reuse).",
        "purpose": "Cryptographic parameter edge-case checks (alg=none, AES-ECB, weak RSA, AEAD nonce reuse)",
    },
    "https://github.com/stanfordnlp/dspy": {
        "strix_component": "nexus/reasoning_support.py::evaluate_evidence_claim",
        "connected_consumers": "nexus/reasoning_support.py",
        "integration_mechanism": "documentation_derived_concepts",
        "evidence": "Conceptual input/output field separation (observed_facts, assumptions, unresolved_unknowns); zero dspy runtime import.",
        "purpose": "Declarative separation of observed_facts, assumptions, and unresolved_unknowns",
    },
    "https://github.com/microsoft/graphrag": {
        "strix_component": "nexus/dual_knowledge_brain.py + nexus/phase49_knowledge_ingestor.py",
        "connected_consumers": "nexus/dual_knowledge_brain.py::query_unified_knowledge",
        "integration_mechanism": "documentation_derived_concepts",
        "evidence": "Conceptual 1-hop kb_crosswalk & kb_relationships SQLite graph expansion; zero graphrag runtime import.",
        "purpose": "Multi-framework kb_crosswalk & relationship provenance grounding",
    },
    "https://github.com/explodinggradients/ragas": {
        "strix_component": "nexus/phase49_evaluation_harness.py",
        "connected_consumers": "nexus/phase49_1_evaluation_runner.py",
        "integration_mechanism": "documentation_derived_concepts",
        "evidence": "Conceptual claim-grounding & citation faithfulness rubric implemented deterministically; zero ragas import.",
        "purpose": "Deterministic claim-to-evidence grounding & citation accuracy evaluation",
    },
    "https://github.com/instructor-ai/instructor": {
        "strix_component": "nexus/phase49_defensive_integrations.py::validate_structured_report_and_provenance",
        "connected_consumers": "enterprise/report_generator.py::run_offline_defensive_report_validations",
        "integration_mechanism": "documentation_derived_concepts",
        "evidence": "Conceptual typed schema output validation implemented via installed jsonschema; zero instructor import.",
        "purpose": "Typed schema validation of structured security conclusions",
    },
    "https://github.com/beir-cellar/beir": {
        "strix_component": "nexus/phase49_evaluation_harness.py",
        "connected_consumers": "nexus/phase49_1_evaluation_runner.py",
        "integration_mechanism": "adapted_algorithms",
        "evidence": "Standardized Hit@1, Hit@5, Hit@10, and MRR ranking formulas verified against beir/retrieval/evaluation.py.",
        "purpose": "Standardized Hit@1, Hit@5, Hit@10, and Mean Reciprocal Rank (MRR) IR evaluation",
    },
    "https://github.com/json-schema-org/json-schema-spec": {
        "strix_component": "nexus/phase49_defensive_integrations.py",
        "connected_consumers": "enterprise/report_generator.py::run_offline_defensive_report_validations",
        "integration_mechanism": "direct_upstream_library_import",
        "evidence": "Direct Python `import jsonschema` (`Draft7Validator`) enforcing JSON Schema Draft specifications.",
        "purpose": "JSON Schema Draft validation across SBOMs, reports, review completeness & model cards",
    },
    "https://github.com/owasp/www-project-top-10-for-large-language-model-applications": {
        "strix_component": "nexus/phase49_defensive_integrations.py::analyze_llm_io_defensively",
        "connected_consumers": "nexus/dual_knowledge_brain.py, external_knowledge/dual_kb_index.db",
        "integration_mechanism": "documentation_derived_concepts",
        "evidence": "10 OWASP LLM 2025 markdown entries ingested into Dual-KB + LLM01/02/06/07 rule taxonomy tags.",
        "purpose": "OWASP LLM01/LLM02/LLM06/LLM07 (2025) defensive guardrail & KB controls",
    },
    "https://github.com/yelp/detect-secrets": {
        "strix_component": "nexus/phase49_defensive_integrations.py::scan_and_redact_sensitive_data",
        "connected_consumers": "enterprise/evidence.py::archive_finding_evidence",
        "integration_mechanism": "adapted_algorithms",
        "evidence": "Adapted base64/hex Shannon entropy formula & placeholder filter heuristics in scan_and_redact_sensitive_data().",
        "purpose": "Shannon entropy calculation & example/placeholder token false-positive suppression",
    },
    "https://github.com/sigmahq/pysigma": {
        "strix_component": "nexus/phase49_defensive_integrations.py::parse_and_validate_detection_rule",
        "connected_consumers": "nexus/reasoning_support.py::review_local_code_or_rule_defensively",
        "integration_mechanism": "independently_implemented_equivalent",
        "evidence": "Independent Python Sigma YAML logsource, selection & boolean condition-token validator (zero sigma package import).",
        "purpose": "Sigma YAML logsource, named selections & boolean condition AST reference verification",
    },
    "https://github.com/dorianbrown/rank_bm25": {
        "strix_component": "nexus/dual_knowledge_brain.py::_build_fts_tiers",
        "connected_consumers": "nexus/dual_knowledge_brain.py::query_dual_knowledge",
        "integration_mechanism": "adapted_algorithms",
        "evidence": "Adapted BM25 field-weight calibration & hyphenated-token anchor normalization executed inside SQLite FTS5 bm25().",
        "purpose": "Hyphenated-anchor normalization & title-weighted BM25 lexical ranking",
    },
}

_LOCALLY_INSTALLED_URLS = frozenset({
    "https://github.com/semgrep/semgrep",
    "https://github.com/pycqa/bandit",
    "https://github.com/gitleaks/gitleaks",
    "https://github.com/trufflesecurity/trufflehog",
    "https://github.com/aquasecurity/trivy",
    "https://github.com/anchore/grype",
    "https://github.com/anchore/syft",
    "https://github.com/bridgecrewio/checkov",
    "https://github.com/virustotal/yara",
    "https://github.com/oasis-open/cti-python-stix2",
    "https://github.com/lief-project/lief",
    "https://github.com/capstone-engine/capstone",
    "https://github.com/refirmlabs/binwalk",
    "https://github.com/sleuthkit/sleuthkit",
    "https://github.com/exiftool/exiftool",
    "https://github.com/open-telemetry/opentelemetry-python",
    "https://github.com/json-schema-org/json-schema-spec",
    "https://github.com/pydantic/pydantic",
})


def _detect_invocation_classification(explicit_context: str = "") -> str:
    """
    Strictly classify whether an invocation comes from a controlled test/evaluation or genuine production runtime.
    Never classifies pytest, unittest, STRIX_TEST_MODE, /tmp workspaces, or evaluation harnesses as `production`.
    """
    ctx = str(explicit_context or "").strip().lower()
    if ctx in ("controlled_test", "test", "evaluation", "synthetic", "benchmark"):
        return "controlled_test"
    if (
        os.environ.get("STRIX_TEST_MODE", "").strip() == "1"
        or os.environ.get("STRIX_TEST_ISOLATION", "").strip() == "1"
    ):
        return "controlled_test"
    for _env_dir in ("STRIX_PROJECTS_DIR", "STRIX_PROJECTS_ROOT", "STRIX_HOME_OVERRIDE"):
        if os.environ.get(_env_dir, "").strip().startswith(("/tmp/", "/var/tmp/")):
            return "controlled_test"
    _pid_u = os.environ.get("STRIX_ACTIVE_PROJECT_ID", "").strip().upper()
    _rid_u = os.environ.get("STRIX_ACTIVE_RUN_ID", "").strip().upper()
    _synth_prefixes = ("PRJ-TEST", "PRJ-DI-", "PRJ-MOCK", "PRJ-DEEP", "RUN-TEST", "RUN-DI-", "RUN-DEEP", "RUN-MOCK")
    if _pid_u.startswith(_synth_prefixes) or _rid_u.startswith(_synth_prefixes):
        return "controlled_test"
    if "pytest" in sys.modules or "unittest" in sys.modules:
        return "controlled_test"
    try:
        frame = sys._getframe(1)
        depth = 0
        while frame is not None and depth < 64:
            fn = str(frame.f_code.co_filename or "")
            base = os.path.basename(fn).lower()
            if (
                base.startswith("test_")
                or base.endswith("_test.py")
                or "/tests/" in fn
                or "evaluation_harness" in base
                or "evaluation_runner" in base
                or "/research/phase49" in fn
            ):
                return "controlled_test"
            frame = frame.f_back
            depth += 1
    except Exception:
        pass
    if ctx == "production":
        return "production"
    return "controlled_test" if not _rid_u else "production"


def register_component_import(component_id: str) -> None:
    _IMPORTED_COMPONENTS.add(str(component_id))


def record_phase49_telemetry_event(
    *,
    event_kind: str,
    component_id: str,
    source_id: str = "phase49_defensive_integrations",
    source_revision: str = "4.9.1",
    invocation_context: str = "",
    duration_ms: float = 0.0,
    result_status: str = "completed",
    error_category: str = "",
    resource_overhead: dict[str, Any] | None = None,
    output_validated: bool = False,
    cited_count: int = 0,
    supplied_as_context: bool = False,
) -> dict[str, Any]:
    """
    Record lightweight, secret-free utilization metadata (Section 9).
    Never records raw inputs, secrets, prompts, credentials, or customer evidence.
    """
    cls = _detect_invocation_classification(invocation_context)
    ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    rec = {
        "event_kind": str(event_kind)[:64],
        "component_id": str(component_id)[:96],
        "source_id": str(source_id)[:96],
        "source_revision": str(source_revision)[:48],
        "invocation_context": str(invocation_context or cls)[:64],
        "timestamp_utc": ts,
        "duration_ms": round(float(duration_ms or 0.0), 3),
        "result_status": "completed" if result_status in ("ok", "completed", "valid") else "failed",
        "error_category": str(error_category or "").split(":", 1)[0][:64],
        "resource_overhead": {
            "elapsed_ms": round(float((resource_overhead or {}).get("elapsed_ms", duration_ms) or 0.0), 3),
            "peak_memory_kb": round(float((resource_overhead or {}).get("peak_memory_kb", 0.0) or 0.0), 2),
        },
        "output_validated": bool(output_validated),
        "cited_count": int(cited_count or 0),
        "supplied_as_context": bool(supplied_as_context),
        "classification": cls,
    }
    log_p = PRODUCTION_TELEMETRY_LOG if cls == "production" else CONTROLLED_TELEMETRY_LOG
    try:
        from nexus.observability import rotate_jsonl_if_needed

        log_p.parent.mkdir(parents=True, exist_ok=True)
        line = json.dumps(rec, separators=(",", ":")) + "\n"
        lock_p = log_p.parent / f".{log_p.name}.lock"
        with _TELEMETRY_LOCK:
            with lock_p.open("a+", encoding="utf-8") as lfh:
                fcntl.flock(lfh.fileno(), fcntl.LOCK_EX)
                try:
                    rotate_jsonl_if_needed(log_p, max_bytes=5 * 1024 * 1024, keep_files=2)
                    with log_p.open("a", encoding="utf-8") as fh:
                        fh.write(line)
                finally:
                    fcntl.flock(lfh.fileno(), fcntl.LOCK_UN)
    except Exception:
        pass
    return rec


_LOG_TAIL_CACHE: OrderedDict[str, tuple[int, int, int, list[dict[str, Any]]]] = OrderedDict()
_LOG_TAIL_CACHE_MAX = 16


def _read_telemetry_log_bounded(path: Path, max_lines: int = 4000) -> list[dict[str, Any]]:
    if not path.is_file():
        return []
    try:
        st = path.stat()
        p_key = str(path)
        with _CACHE_STATE_LOCK:
            hit = _LOG_TAIL_CACHE.get(p_key)
            if hit is not None and hit[0] == st.st_mtime_ns and hit[1] == st.st_size and hit[2] == max_lines:
                _LOG_TAIL_CACHE.move_to_end(p_key)
                return hit[3]
        max_bytes = max(65536, int(max_lines) * 380)
        with path.open("rb") as fh:
            if st.st_size > max_bytes:
                fh.seek(st.st_size - max_bytes)
                _ = fh.readline()  # discard partial first line
            raw_bytes = fh.read()
        raw_lines = raw_bytes.decode("utf-8", errors="ignore").splitlines()[-max_lines:]
        out = []
        for ln in raw_lines:
            if ln.strip():
                try:
                    obj = json.loads(ln)
                    if isinstance(obj, dict):
                        out.append(obj)
                except Exception:
                    pass
        with _CACHE_STATE_LOCK:
            _LOG_TAIL_CACHE[p_key] = (st.st_mtime_ns, st.st_size, max_lines, out)
            _LOG_TAIL_CACHE.move_to_end(p_key)
            while len(_LOG_TAIL_CACHE) > _LOG_TAIL_CACHE_MAX:
                _LOG_TAIL_CACHE.popitem(last=False)
        return out
    except Exception:
        return []


_CALL_GRAPH_SEED_CACHE = STRIX_ROOT / "nexus" / "p49_call_graph_cache.json"
_CALL_GRAPH_DISK_CACHE = STRIX_ROOT / "run" / "p49_call_graph_cache.json"
_CALL_GRAPH_CACHE: tuple[tuple[int, ...], dict[str, dict[str, Any]]] | None = None
_TEL_SUMMARY_CACHE: tuple[tuple[int, ...], dict[str, Any]] | None = None


def inspect_defensive_call_graph() -> dict[str, dict[str, Any]]:
    """AST-verify actual non-test vs test callers across the STRIX codebase for all 9 defensive components."""
    global _CALL_GRAPH_CACHE
    scan_files = [
        "nexus/phase49_defensive_integrations.py",
        "nexus/phase49_knowledge_ingestor.py",
        "nexus/dual_knowledge_brain.py",
        "nexus/reasoning_support.py",
        "nexus/finding_accuracy.py",
        "nexus/observability.py",
        "nexus/visual_brain_telemetry.py",
        "enterprise/evidence.py",
        "enterprise/report_generator.py",
        "skill_dashboard.py",
        "nexus/phase49_1_evaluation_runner.py",
        "test_phase49_master_integration.py",
        "test_phase49_1_acceptance_assurance.py",
    ]
    mtimes_sig = tuple(
        int((STRIX_ROOT / rel).stat().st_mtime_ns) if (STRIX_ROOT / rel).is_file() else 0
        for rel in scan_files
    )
    if _CALL_GRAPH_CACHE is not None and _CALL_GRAPH_CACHE[0] == mtimes_sig:
        return _CALL_GRAPH_CACHE[1]
    for _cache_path in (_CALL_GRAPH_DISK_CACHE, _CALL_GRAPH_SEED_CACHE):
        if _cache_path.is_file():
            try:
                _dc = json.loads(_cache_path.read_text(encoding="utf-8"))
                if isinstance(_dc, dict) and tuple(_dc.get("sig") or ()) == mtimes_sig and isinstance(_dc.get("graph"), dict):
                    _CALL_GRAPH_CACHE = (mtimes_sig, _dc["graph"])
                    return _dc["graph"]
            except Exception:
                pass
    graph: dict[str, dict[str, Any]] = {
        fn: {
            "defined_in": "nexus/phase49_defensive_integrations.py",
            "defined": False,
            "non_test_importers": [],
            "non_test_callers": [],
            "test_and_eval_callers": [],
        }
        for fn in NINE_DEFENSIVE_COMPONENTS
    }
    for rel in scan_files:
        fp = STRIX_ROOT / rel
        if not fp.is_file():
            continue
        try:
            tree = ast.parse(fp.read_text(encoding="utf-8", errors="ignore"), filename=rel)
        except Exception:
            continue
        is_test_or_eval = (
            rel.startswith("test_")
            or "evaluation_runner" in rel
            or "evaluation_harness" in rel
        )
        for node in ast.walk(tree):
            if rel == "nexus/phase49_defensive_integrations.py" and isinstance(node, ast.FunctionDef):
                if node.name in graph:
                    graph[node.name]["defined"] = True
                    graph[node.name]["defined_lineno"] = node.lineno
            elif isinstance(node, ast.ImportFrom) and node.module and "phase49_defensive_integrations" in node.module:
                for alias in node.names:
                    if alias.name in graph and not is_test_or_eval and rel != "nexus/phase49_defensive_integrations.py":
                        graph[alias.name]["non_test_importers"].append(f"{rel}:{node.lineno}")
            elif isinstance(node, ast.Call):
                cname = node.func.id if isinstance(node.func, ast.Name) else (node.func.attr if isinstance(node.func, ast.Attribute) else "")
                if cname in graph and rel != "nexus/phase49_defensive_integrations.py":
                    loc = f"{rel}:{node.lineno}"
                    if is_test_or_eval:
                        graph[cname]["test_and_eval_callers"].append(loc)
                    else:
                        graph[cname]["non_test_callers"].append(loc)
    with _CACHE_STATE_LOCK:
        _CALL_GRAPH_CACHE = (mtimes_sig, graph)
    try:
        _CALL_GRAPH_DISK_CACHE.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_p = tempfile.mkstemp(prefix=".p49_cg_", suffix=".tmp", dir=str(_CALL_GRAPH_DISK_CACHE.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(json.dumps({"sig": list(mtimes_sig), "graph": graph}))
            os.replace(tmp_p, _CALL_GRAPH_DISK_CACHE)
        except Exception:
            try:
                os.unlink(tmp_p)
            except OSError:
                pass
    except Exception:
        pass
    return graph


def get_phase49_telemetry_summary() -> dict[str, Any]:
    """Summarize the 12 Section 9 telemetry states & per-component Section 24 dashboard statuses."""
    global _TEL_SUMMARY_CACHE
    c_st = CONTROLLED_TELEMETRY_LOG.stat() if CONTROLLED_TELEMETRY_LOG.is_file() else None
    p_st = PRODUCTION_TELEMETRY_LOG.stat() if PRODUCTION_TELEMETRY_LOG.is_file() else None
    call_graph = inspect_defensive_call_graph()
    tel_sig = (
        int(c_st.st_mtime_ns) if c_st else 0,
        int(c_st.st_size) if c_st else 0,
        int(p_st.st_mtime_ns) if p_st else 0,
        int(p_st.st_size) if p_st else 0,
        id(call_graph),
        len(_IMPORTED_COMPONENTS),
    )
    if _TEL_SUMMARY_CACHE is not None and _TEL_SUMMARY_CACHE[0] == tel_sig:
        return _TEL_SUMMARY_CACHE[1]
    ctrl_events = _read_telemetry_log_bounded(CONTROLLED_TELEMETRY_LOG)
    prod_events = _read_telemetry_log_bounded(PRODUCTION_TELEMETRY_LOG)

    per_comp: dict[str, dict[str, Any]] = {}
    for fn in NINE_DEFENSIVE_COMPONENTS:
        cg = call_graph[fn]
        c_evs = [e for e in ctrl_events if e.get("component_id") == fn]
        p_evs = [e for e in prod_events if e.get("component_id") == fn]
        c_ok = sum(1 for e in c_evs if e.get("result_status") == "completed")
        c_fail = sum(1 for e in c_evs if e.get("result_status") == "failed")
        p_ok = sum(1 for e in p_evs if e.get("result_status") == "completed")
        p_fail = sum(1 for e in p_evs if e.get("result_status") == "failed")
        last_ctrl = c_evs[-1]["timestamp_utc"] if c_evs else None
        last_prod = p_evs[-1]["timestamp_utc"] if p_evs else None
        connected = bool(cg["non_test_callers"])
        call_graph_class = (
            "Implemented and connected"
            if connected
            else ("Test-only" if cg["test_and_eval_callers"] else "Implemented but disconnected")
        )
        per_comp[fn] = {
            "component_id": fn,
            "defined_in": f"{cg['defined_in']}:{cg.get('defined_lineno', 0)}",
            "call_graph_classification": call_graph_class,
            "non_test_importers": cg["non_test_importers"],
            "non_test_callers": cg["non_test_callers"],
            "test_and_eval_callers_count": len(cg["test_and_eval_callers"]),
            "controlled_invocations": len(c_evs),
            "controlled_completed": c_ok,
            "controlled_failed": c_fail,
            "production_invocations": len(p_evs),
            "production_completed": p_ok,
            "production_failed": p_fail,
            "last_controlled_invocation_utc": last_ctrl,
            "last_production_invocation_utc": last_prod,
            "dashboard_states": {
                "available": bool(cg["defined"]),
                "connected": connected,
                "test_only": bool(not connected and cg["test_and_eval_callers"]),
                "locally_validated": c_ok > 0,
                "production_utilization_observed": p_ok > 0,
                "production_utilization_unknown": False,
                "disconnected": not connected,
                "failed": False,
                "deferred": False,
                "reference_only": False,
            },
        }

    kb_ctrl = [e for e in ctrl_events if e.get("event_kind") == "knowledge_retrieval"]
    kb_prod = [e for e in prod_events if e.get("event_kind") == "knowledge_retrieval"]
    prod_completed_sources = sorted({
        str(e.get("source_id") or "").strip().lower()
        for e in prod_events
        if e.get("result_status") == "completed" and str(e.get("source_id") or "").strip()
    })

    telemetry_12 = {
        "function_available": sum(1 for v in per_comp.values() if v["dashboard_states"]["available"]),
        "function_imported": len(_IMPORTED_COMPONENTS | {fn for fn, v in per_comp.items() if v["non_test_importers"]}),
        "function_invoked": sum(v["controlled_invocations"] + v["production_invocations"] for v in per_comp.values()),
        "function_completed": sum(v["controlled_completed"] + v["production_completed"] for v in per_comp.values()),
        "function_failed": sum(v["controlled_failed"] + v["production_failed"] for v in per_comp.values()),
        "output_validated": sum(1 for e in (ctrl_events + prod_events) if e.get("output_validated")),
        "knowledge_retrieved": len(kb_ctrl) + len(kb_prod),
        "knowledge_supplied_as_context": sum(1 for e in (kb_ctrl + kb_prod) if e.get("supplied_as_context")),
        "knowledge_explicitly_cited": sum(int(e.get("cited_count") or 0) for e in (kb_ctrl + kb_prod)),
        "knowledge_used_by_controlled_evaluation": len(kb_ctrl),
        "production_utilization_observed": sum(v["production_completed"] for v in per_comp.values()) + len(kb_prod),
        "production_utilization_unknown": 0,
    }
    res_summary = {
        "telemetry_12_states": telemetry_12,
        "controlled_events_recorded": len(ctrl_events),
        "production_events_recorded": len(prod_events),
        "production_completed_sources": prod_completed_sources,
        "defensive_components_9": per_comp,
    }
    _TEL_SUMMARY_CACHE = (tel_sig, res_summary)
    return res_summary


def compute_phase49_utilization_and_observability() -> dict[str, Any]:
    """Build the authoritative Phase 4.9 / 4.9.1 research, KB quality, call-graph & utilization snapshot."""
    from nexus.methodology_catalog import METHODOLOGY_BY_ID
    from nexus.phase49_reference_methodologies import get_phase49_reference_methodologies

    inv_p = MANIFESTS_DIR / "phase49_repository_inventory.json"
    ing_p = MANIFESTS_DIR / "phase49_ingestion_result.json"
    pre_p = MANIFESTS_DIR / "pre_upgrade_baseline_metrics.json"
    post_p = MANIFESTS_DIR / "post_upgrade_phase49_metrics.json"
    func_p = MANIFESTS_DIR / "phase49_functional_test_verified.json"
    p491_pre_p = STRIX_ROOT / "research" / "phase49_1" / "datasets" / "pre_phase49_1_baseline_metrics.json"
    p491_post_p = STRIX_ROOT / "research" / "phase49_1" / "datasets" / "post_phase49_1_acceptance_metrics.json"

    inv_doc = json.loads(inv_p.read_text(encoding="utf-8")) if inv_p.is_file() else {"summary": {}, "repositories": []}
    ing_doc = json.loads(ing_p.read_text(encoding="utf-8")) if ing_p.is_file() else {}
    pre_doc = json.loads(pre_p.read_text(encoding="utf-8")) if pre_p.is_file() else {}
    post_doc = json.loads(post_p.read_text(encoding="utf-8")) if post_p.is_file() else {}
    p491_pre = json.loads(p491_pre_p.read_text(encoding="utf-8")) if p491_pre_p.is_file() else {}
    p491_post = json.loads(p491_post_p.read_text(encoding="utf-8")) if p491_post_p.is_file() else {}
    try:
        func_tested_ok = bool(json.loads(func_p.read_text(encoding="utf-8")).get("all_passed")) if func_p.is_file() else False
    except Exception:
        func_tested_ok = False

    indexed_repo_urls: set[str] = set()
    kb_totals: dict[str, Any] = {
        "dual_kb_records": 0,
        "dual_kb_distinct_content_hashes": 0,
        "dual_kb_immutable_40hex_commit_records": 0,
        "dual_kb_redistributable_records": 0,
        "dual_kb_quarantined_non_redistributable_records": 0,
        "kb_relationships": 0,
        "kb_crosswalk": 0,
        "unresolved_refs_historical_preserved": 0,
        "exact_provenance_reconciled_refs": 0,
        "remaining_unreconciled_refs": 0,
        "strix_kb_docs": 0,
        "strix_kb_distinct_content_hashes": 0,
        "gross_combined_records": 0,
        "provenance_complete_records": 0,
    }
    dual_hashes: set[str] = set()
    strix_hashes: set[str] = set()
    if DUAL_KB_DB.is_file():
        con = sqlite3.connect(f"file:{DUAL_KB_DB}?mode=ro", uri=True)
        try:
            tbls = {r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for (ru,) in con.execute("SELECT DISTINCT LOWER(TRIM(source_repository)) FROM kb_records WHERE source_repository IS NOT NULL"):
                if ru:
                    indexed_repo_urls.add(ru.rstrip("/"))
            kb_totals["dual_kb_records"] = con.execute("SELECT COUNT(*) FROM kb_records").fetchone()[0]
            dual_hashes = {r[0] for r in con.execute("SELECT DISTINCT content_hash FROM kb_records WHERE COALESCE(content_hash,'')!=''")}
            kb_totals["dual_kb_distinct_content_hashes"] = len(dual_hashes)
            kb_totals["dual_kb_immutable_40hex_commit_records"] = con.execute(
                "SELECT COUNT(*) FROM kb_records WHERE length(source_commit)=40 AND source_commit GLOB '[0-9a-fA-F]*'"
            ).fetchone()[0]
            kb_totals["dual_kb_redistributable_records"] = con.execute("SELECT COUNT(*) FROM kb_records WHERE redistributable=1").fetchone()[0]
            kb_totals["dual_kb_quarantined_non_redistributable_records"] = con.execute("SELECT COUNT(*) FROM kb_records WHERE redistributable=0").fetchone()[0]
            kb_totals["kb_relationships"] = con.execute("SELECT COUNT(*) FROM kb_relationships").fetchone()[0]
            kb_totals["kb_crosswalk"] = con.execute("SELECT COUNT(*) FROM kb_crosswalk").fetchone()[0]
            kb_totals["unresolved_refs_historical_preserved"] = con.execute("SELECT COUNT(*) FROM unresolved_refs").fetchone()[0]
            if "reconciled_unresolved_refs_audit" in tbls:
                kb_totals["exact_provenance_reconciled_refs"] = con.execute("SELECT COUNT(*) FROM reconciled_unresolved_refs_audit").fetchone()[0]
            kb_totals["remaining_unreconciled_refs"] = max(
                0, kb_totals["unresolved_refs_historical_preserved"] - kb_totals["exact_provenance_reconciled_refs"]
            )
            kb_totals["provenance_complete_records"] = con.execute(
                "SELECT COUNT(*) FROM kb_records WHERE COALESCE(source_repository,'')!='' AND COALESCE(content_hash,'')!='' AND COALESCE(source_license,'')!=''"
            ).fetchone()[0]
        finally:
            con.close()
    if STRIX_KB_DB.is_file():
        con2 = sqlite3.connect(f"file:{STRIX_KB_DB}?mode=ro", uri=True)
        try:
            kb_totals["strix_kb_docs"] = con2.execute("SELECT COUNT(*) FROM docs").fetchone()[0]
            strix_hashes = {r[0] for r in con2.execute("SELECT DISTINCT content_hash FROM docs WHERE COALESCE(content_hash,'')!=''")}
            kb_totals["strix_kb_distinct_content_hashes"] = len(strix_hashes)
        finally:
            con2.close()

    kb_totals["gross_combined_records"] = kb_totals["dual_kb_records"] + kb_totals["strix_kb_docs"]
    kb_totals["globally_deduplicated_content_hashes"] = len(dual_hashes | strix_hashes)
    ext_idx_p = STRIX_ROOT / "external_knowledge" / "anthropic_and_burpai_index.db"
    if ext_idx_p.is_file():
        con3 = sqlite3.connect(f"file:{ext_idx_p}?mode=ro", uri=True)
        try:
            kb_totals["ext_anthropic_burpai_records"] = con3.execute("SELECT COUNT(*) FROM ext_knowledge_records").fetchone()[0]
            kb_totals["total_all_3_stores_records"] = kb_totals["gross_combined_records"] + kb_totals["ext_anthropic_burpai_records"]
        except Exception:
            pass
        finally:
            con3.close()

    retrieved_source_ids: set[str] = set()
    for pq in (post_doc.get("per_query") or []):
        sid = str(pq.get("top1_source") or "").strip().lower()
        if sid:
            retrieved_source_ids.add(sid)

    retrieved_repo_urls: set[str] = set()
    if DUAL_KB_DB.is_file() and retrieved_source_ids:
        con = sqlite3.connect(f"file:{DUAL_KB_DB}?mode=ro", uri=True)
        try:
            q_marks = ",".join("?" for _ in retrieved_source_ids)
            for (ru,) in con.execute(
                f"SELECT DISTINCT LOWER(TRIM(source_repository)) FROM kb_records WHERE LOWER(source_id) IN ({q_marks})",
                tuple(retrieved_source_ids),
            ):
                if ru:
                    retrieved_repo_urls.add(ru.rstrip("/"))
        finally:
            con.close()

    ref_meths = get_phase49_reference_methodologies()
    ref_meth_repos = {m["source_repository"].lower().rstrip("/") for m in ref_meths}
    tel_summary = get_phase49_telemetry_summary()
    has_genuine_prod_usage = tel_summary["production_events_recorded"] > 0
    prod_comp_map = tel_summary.get("defensive_components_9") or {}
    prod_completed_fns = {
        fn for fn, info in prod_comp_map.items()
        if int((info or {}).get("production_completed") or 0) > 0
    }
    prod_completed_sources = set(tel_summary.get("production_completed_sources") or ())

    state_counts = {s: 0 for s in UTILIZATION_17_STATES}
    mechanism_counts: Counter[str] = Counter()
    repo_matrix: list[dict[str, Any]] = []

    for r in (inv_doc.get("repositories") or []):
        u_low = str(r.get("url") or "").lower().rstrip("/")
        dec = str(r.get("decision") or "")
        avail = bool(r.get("available"))
        cloned_ok = (r.get("clone_status") == "cloned") and bool(r.get("local_clone_path")) and Path(r["local_clone_path"]).is_dir()
        inspected = bool(cloned_ok and r.get("source_inspected"))
        is_sel = dec in ("selected_integrated", "selected_indexed")
        is_integ = bool(u_low in INTEGRATION_DESTINATIONS_BY_URL and cloned_ok)
        is_idx = bool(u_low in indexed_repo_urls)
        is_mapped = bool(is_integ or is_idx or (u_low in ref_meth_repos))
        is_ftested = bool(is_integ and func_tested_ok)
        is_ret = bool(u_low in retrieved_repo_urls)
        is_consumed_eval = bool(is_ret or is_ftested)

        dest_info = INTEGRATION_DESTINATIONS_BY_URL.get(u_low, {})
        strix_comp_str = str(dest_info.get("strix_component") or "")
        comp_fn = strix_comp_str.split("::", 1)[1].strip() if "::" in strix_comp_str else ""
        repo_prod_obs = bool(
            has_genuine_prod_usage
            and (
                (comp_fn and comp_fn in prod_completed_fns)
                or (
                    u_low == "https://github.com/json-schema-org/json-schema-spec"
                    and any("jsonschema" in src for src in prod_completed_sources)
                )
            )
        )
        mech = dest_info.get("integration_mechanism", "reference_knowledge_only" if is_idx else ("installed_upstream_cli" if u_low in _LOCALLY_INSTALLED_URLS else "not_integrated"))
        if is_integ:
            mechanism_counts[mech] += 1

        states = {
            "discovered": True,
            "evaluated": avail,
            "cloned": cloned_ok,
            "source_inspected": inspected,
            "architecture_understood": inspected,
            "selected": is_sel,
            "installed": u_low in _LOCALLY_INSTALLED_URLS,
            "indexed": is_idx,
            "mapped": is_mapped,
            "functionally_tested": is_ftested,
            "integrated": is_integ,
            "retrieved": is_ret,
            "consumed_by_controlled_evaluation": is_consumed_eval,
            "production_utilization_observed": repo_prod_obs,
            "reference_only": dec == "reference_only",
            "rejected": dec == "rejected",
            "unavailable": not avail,
        }
        for sk, sv in states.items():
            if sv:
                state_counts[sk] += 1

        repo_matrix.append({
            "index": r["index"],
            "name": r["name"],
            "url": r["url"],
            "category": r["category"],
            "commit_sha": r.get("commit_sha", ""),
            "license": r.get("inspected_license") or r.get("expected_license", ""),
            "decision": dec,
            "disk_mb": r.get("disk_consumption_mb", 0.0),
            "integration_mechanism": mech,
            "integration_evidence": dest_info.get("evidence", ""),
            "strix_destination": dest_info.get("strix_component", "dual_kb_index.db (reference knowledge)" if is_idx else ""),
            "connected_consumers": dest_info.get("connected_consumers", ""),
            "states": states,
        })

    nonempty_prov_pct = round(100.0 * kb_totals["provenance_complete_records"] / max(1, kb_totals["dual_kb_records"]), 2)
    immutable_40hex_pct = round(100.0 * kb_totals["dual_kb_immutable_40hex_commit_records"] / max(1, kb_totals["dual_kb_records"]), 2)

    return {
        "schema_version": "4.9.0",
        "phase49_1_assurance_version": "4.9.1",
        "executable_methodologies_preserved": len(METHODOLOGY_BY_ID),
        "reference_only_methodologies_count": len(ref_meths),
        "repository_summary": inv_doc.get("summary") or {},
        "repository_30_mechanism_breakdown": dict(mechanism_counts),
        "utilization_17_counts": state_counts,
        "utilization_telemetry_12": tel_summary["telemetry_12_states"],
        "controlled_vs_production_telemetry": {
            "controlled_test_events": tel_summary["controlled_events_recorded"],
            "production_events": tel_summary["production_events_recorded"],
            "production_adoption_status": "PRODUCTION_UTILIZATION_OBSERVED" if has_genuine_prod_usage else "PRODUCTION_UTILIZATION_PENDING",
        },
        "defensive_components_9": tel_summary["defensive_components_9"],
        "knowledge_base_totals": {
            **kb_totals,
            "provenance_coverage_pct": nonempty_prov_pct,
            "nonempty_metadata_fields_pct": nonempty_prov_pct,
            "immutable_40hex_commit_sha_pct": immutable_40hex_pct,
        },
        "ingestion_audit": ing_doc.get("pass1") or {},
        "idempotency_second_pass": {
            "net_added_records": (ing_doc.get("pass2_idempotency") or {}).get("net_added_records", 0),
            "new_crosswalks_added": (ing_doc.get("pass2_idempotency") or {}).get("new_crosswalks_added", 0),
            "new_relationships_added": (ing_doc.get("pass2_idempotency") or {}).get("new_relationships_added", 0),
        },
        "heldout_evaluation_comparison": {
            "dataset_sha256": post_doc.get("dataset_sha256") or pre_doc.get("dataset_sha256", ""),
            "llm_weights_modified": False,
            "pre_upgrade_metrics": pre_doc.get("metrics") or {},
            "post_upgrade_metrics": post_doc.get("metrics") or {},
        },
        "phase49_1_independent_evaluation": {
            "dataset_sha256": p491_post.get("dataset_sha256") or p491_pre.get("dataset_sha256", ""),
            "total_cases": (p491_post.get("sample_counts") or p491_pre.get("sample_counts") or {}).get("total_cases", 0),
            "pre_phase49_1_metrics": p491_pre.get("metrics_21") or {},
            "post_phase49_1_metrics": p491_post.get("metrics_21") or {},
        },
        "known_limitations": [
            "Phase 4.9 / 4.9.1 improvements reflect deterministic retrieval, crosswalk, schema validation, static/config analysis, DSSE signature verification, and calibrated evidence rules — underlying LLM model weights were not modified.",
            "Default non-strict Docker 'bridge' mode retains raw SOCK_STREAM/SOCK_DGRAM socket egress outside HTTP_PROXY; full kernel raw-socket containment requires unshare -Urn or --auth-mode strict (--network none).",
            "Historical verification seals (sv=1/sv=2) remain unkeyed SHA-256 content digests (digest_only_unauthenticated) providing tamper-evidence against accidental corruption, whereas DSSE SLSA attestations verify asymmetric Ed25519/ECDSA/RSA signatures when a trusted public key is supplied.",
            "347 pre-Phase-4.9 Dual-KB records carry 12-char short SHAs or branch-date tags rather than 40-char immutable commit SHAs (99.09% 40-hex commit coverage); strix_kb.db legacy records carry version tags.",
            "Unlabeled Docker containers (angry_taussig, gallant_swartz, kind_kirch) lack explicit strix.project_id/run_id labels and are preserved untouched per active/ambiguous-workload safety rules.",
            (
                f"{tel_summary['production_events_recorded']} genuine production utilization event(s) observed across "
                f"{len(prod_completed_fns)} defensive validator(s); synthetic evaluation telemetry remains strictly isolated from production adoption metrics."
                if has_genuine_prod_usage
                else "Zero production utilization events have occurred for Phase 4.9 defensive validators; synthetic evaluation telemetry is strictly isolated from production adoption metrics."
            ),
        ],
        "repositories": repo_matrix,
    }
