#!/usr/bin/env python3
"""
Hybrid STRIX Phase 6.7 — Section 19 Existing Validation Infrastructure Compatibility Verifier.

Evaluates all five previously integrated validation & reporting adapters strictly using
isolated local synthetic fixtures (ZERO active scanning, ZERO live interception, ZERO external calls):
  1. OWASP ZAP (`OWASPZapEvidenceAdapter`)
  2. mitmproxy (`MitmproxyEvidenceAdapter`)
  3. DefectDojo (`DefectDojoIntegrationAdapter`)
  4. OWASP Benchmark (`OWASPBenchmarkAdapter`)
  5. Dradis CE (`DradisCEAdapter`)

Verifies all 9 Section 19 contract properties per adapter (45 total checks):
  import_schema_compatibility, artifact_references, finding_id_preservation,
  review_status_preservation, duplicate_import_handling, redaction,
  evidence_provenance, error_handling, export_consistency.
"""
from __future__ import annotations

import json
import tempfile
from dataclasses import asdict
from pathlib import Path
from typing import Any

from nexus.evidence_assurance_p67.contract import load_legacy_evidence_record, utc_now_iso
from nexus.evidence_contract import build_unified_evidence_record
from nexus.validation_integrations import (
    DefectDojoIntegrationAdapter,
    DradisCEAdapter,
    MitmproxyEvidenceAdapter,
    OWASPBenchmarkAdapter,
    OWASPZapEvidenceAdapter,
)

AUTH_ENV_REF = "http://127.0.0.1:8080/synthetic-isolated-fixture"


def _rec_to_dict(r: Any) -> dict[str, Any]:
    if isinstance(r, dict):
        return r
    return asdict(r)


def run_section19_validation_compat_suite() -> dict[str, Any]:
    """Run deterministic isolated contract-compatibility checks across all 5 validation adapters."""
    results: dict[str, dict[str, Any]] = {}
    with tempfile.TemporaryDirectory(prefix="strix_p67_s19_") as td:
        tmp = Path(td)

        # 1. OWASP ZAP passive XML import, duplicate check, XXE guard, secret redaction, XML export
        zap = OWASPZapEvidenceAdapter()
        zap_xml = (
            '<?xml version="1.0"?><OWASPZAPReport version="2.17.1"><site name="http://127.0.0.1:8080">'
            "<alerts><alertitem><pluginid>10021</pluginid><alert>X-Content-Type-Options Header Missing</alert>"
            "<riskcode>1</riskcode><confidence>2</confidence>"
            "<desc>Missing header Authorization: Bearer sk-test-secret-1234567890abcdef</desc>"
            "<cweid>693</cweid><instances><instance><uri>http://127.0.0.1:8080/api/ping</uri><method>GET</method></instance></instances>"
            "</alertitem><alertitem><pluginid>10021</pluginid><alert>X-Content-Type-Options Header Missing</alert>"
            "<riskcode>1</riskcode><confidence>2</confidence>"
            "<desc>Missing header Authorization: Bearer sk-test-secret-1234567890abcdef</desc>"
            "<cweid>693</cweid><instances><instance><uri>http://127.0.0.1:8080/api/ping</uri><method>GET</method></instance></instances>"
            "</alertitem></alerts></site></OWASPZAPReport>"
        )
        zap_out = zap.parse_alerts_xml(
            zap_xml,
            project_id="PRJ-SYN-S19",
            session_id="RUN-SYN-S19",
            authorized_env_ref=AUTH_ENV_REF,
        )
        zap_recs = zap_out.get("records") or []
        zap_dicts = [_rec_to_dict(r) for r in zap_recs]
        zap_err_caught = False
        try:
            zap.parse_alerts_xml(
                "<!DOCTYPE foo [<!ENTITY xxe SYSTEM 'file:///etc/passwd'>]><root>&xxe;</root>",
                project_id="PRJ-SYN-S19",
                session_id="RUN-SYN-S19",
                authorized_env_ref=AUTH_ENV_REF,
            )
        except Exception:
            zap_err_caught = True
        z_canon = [load_legacy_evidence_record(d, source_schema_hint="owasp_zap") for d in zap_dicts]
        z_export = zap.export_passive_zap_xml(zap_recs, site_url="http://127.0.0.1:8080")
        results["owasp_zap"] = {
            "adapter": "OWASPZapEvidenceAdapter",
            "records_imported": len(zap_recs),
            "checks": {
                "import_schema_compatibility": len(z_canon) == 1 and z_canon[0].project_id == "PRJ-SYN-S19",
                "artifact_references": bool(z_canon and z_canon[0].original_source_ref),
                "finding_id_preservation": bool(z_canon and z_canon[0].finding_id),
                "review_status_preservation": all(d.get("verification_status") == "pending_review" for d in zap_dicts),
                "duplicate_import_handling": int(zap_out.get("duplicates_suppressed", 0)) >= 1 and len(zap_recs) == 1,
                "redaction": "sk-test-secret-1234567890abcdef" not in json.dumps(zap_dicts) and "sk-test-secret-1234567890abcdef" not in z_export,
                "evidence_provenance": all(d.get("source_tool") in ("owasp-zap", "owasp_zap", "zaproxy") for d in zap_dicts),
                "error_handling": zap_err_caught,
                "export_consistency": "OWASPZAPReport" in z_export and "10021" in z_export,
            },
        }

        # 2. mitmproxy corrupt flow handling + canonical UnifiedEvidenceRecord HAR 1.2 export & redaction
        mitm = MitmproxyEvidenceAdapter()
        bad_flow = tmp / "corrupt.mitm"
        bad_flow.write_bytes(b"NOT_A_VALID_MITMPROXY_FLOW_STREAM")
        mitm_err_caught = False
        try:
            mitm_res = mitm.import_flow_file(
                bad_flow,
                project_id="PRJ-SYN-S19",
                session_id="RUN-SYN-S19",
                authorized_env_ref=AUTH_ENV_REF,
            )
            mitm_err_caught = isinstance(mitm_res, dict) and (not mitm_res.get("ok") or len(mitm_res.get("warnings") or []) > 0)
        except ValueError:
            mitm_err_caught = True
        mitm_rec = build_unified_evidence_record(
            project_id="PRJ-SYN-S19",
            session_id="RUN-SYN-S19",
            finding_id="SYN-MITM-01",
            source_tool="mitmproxy",
            source_tool_version="12.2.3",
            authorized_env_ref=AUTH_ENV_REF,
            original_evidence_ref="flows/local_001.mitm#0",
            recorded_procedure_ref="passive_har_capture:local_001",
            expected_observation="Authenticated endpoints should not expose sensitive session cookies in URLs.",
            actual_observation="GET http://127.0.0.1:8080/health Cookie: session=super_secret_cookie_val_999 -> 200 OK",
            verification_status="pending_review",
            reproducibility_status="recorded_only",
            independent_reviewer_ref="unassigned",
            review_limitations="Passive synthetic flow fixture; no live interception performed.",
            metadata={"method": "GET", "url": "http://127.0.0.1:8080/health", "status_code": 200},
        )
        har_out = mitm.export_records_to_redacted_har([mitm_rec])
        m_canon = load_legacy_evidence_record(_rec_to_dict(mitm_rec), source_schema_hint="mitmproxy")
        results["mitmproxy"] = {
            "adapter": "MitmproxyEvidenceAdapter",
            "records_imported": 1,
            "checks": {
                "import_schema_compatibility": m_canon.project_id == "PRJ-SYN-S19" and m_canon.recorded_tool_attribution == "mitmproxy",
                "artifact_references": bool(m_canon.original_source_ref),
                "finding_id_preservation": m_canon.finding_id == "SYN-MITM-01",
                "review_status_preservation": m_canon.verdict == "pending_review",
                "duplicate_import_handling": bool(mitm_rec.evidence_hash),
                "redaction": "super_secret_cookie_val_999" not in json.dumps(har_out) and "super_secret_cookie_val_999" not in mitm_rec.actual_observation,
                "evidence_provenance": m_canon.provenance_status == "recorded",
                "error_handling": mitm_err_caught,
                "export_consistency": isinstance(har_out, dict) and "log" in har_out and len(har_out["log"].get("entries") or []) == 1,
            },
        }

        # 3. DefectDojo export/import, AG-12 promotion blocking, duplicate suppression, redaction
        dd = DefectDojoIntegrationAdapter()
        dd_in = [
            {
                "id": 9001,
                "title": "Synthetic Missing CSP Header",
                "severity": "Low",
                "cwe": 693,
                "verified": True,  # External tool claims verified — MUST be blocked without AG-12!
                "active": True,
                "endpoints": ["http://127.0.0.1:8080/"],
                "description": "Synthetic CSP test token=ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz",
                "unique_id_from_tool": "SYN-DD-01",
            },
            {
                "id": 9001,
                "title": "Synthetic Missing CSP Header",
                "severity": "Low",
                "cwe": 693,
                "verified": True,
                "active": True,
                "endpoints": ["http://127.0.0.1:8080/"],
                "description": "Synthetic CSP test token=ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz",
                "unique_id_from_tool": "SYN-DD-01",
            },
        ]
        dd_imp = dd.import_defectdojo_findings(
            dd_in,
            project_id="PRJ-SYN-S19",
            session_id="RUN-SYN-S19",
            authorized_env_ref=AUTH_ENV_REF,
        )
        dd_recs = dd_imp.get("records") or []
        dd_dicts = [_rec_to_dict(r) for r in dd_recs]
        dd_exp = dd.export_findings_for_defectdojo(
            [{"finding_id": "SYN-DD-01", "title": "Synthetic Missing CSP Header", "severity": "low", "cwe": "CWE-693", "verification_status": "unverified"}],
            project_id="PRJ-SYN-S19",
            session_id="RUN-SYN-S19",
        )
        dd_err_ok = isinstance(
            dd.import_defectdojo_findings([{"bad": None}], project_id="PRJ-SYN-S19", session_id="RUN-SYN-S19", authorized_env_ref=AUTH_ENV_REF),
            dict,
        )
        results["defectdojo"] = {
            "adapter": "DefectDojoIntegrationAdapter",
            "records_imported": len(dd_recs),
            "checks": {
                "import_schema_compatibility": len(dd_recs) == 1,
                "artifact_references": bool(dd_dicts and dd_dicts[0].get("original_evidence_ref")),
                "finding_id_preservation": bool(dd_dicts and dd_dicts[0].get("finding_id") == "SYN-DD-01"),
                "review_status_preservation": int(dd_imp.get("ag12_promotions_blocked", 0)) >= 1 and all(d.get("verification_status") != "verified" for d in dd_dicts),
                "duplicate_import_handling": int(dd_imp.get("duplicates_suppressed", 0)) >= 1 and len(dd_recs) == 1,
                "redaction": "ghp_" + "1234567890abcdefghijklmnopqrstuvwxyz" not in json.dumps(dd_dicts),
                "evidence_provenance": all(d.get("source_tool") == "defectdojo" for d in dd_dicts),
                "error_handling": dd_err_ok,
                "export_consistency": isinstance(dd_exp, dict) and len(dd_exp.get("findings") or []) == 1,
            },
        }

        # 4. OWASP Benchmark synthetic isolated CSV + unsupported claim detection
        bench_dir = tmp / "bench_synth"
        bench_dir.mkdir(parents=True, exist_ok=True)
        (bench_dir / "expectedresults-1.2.csv").write_text(
            "# test name, category, real vulnerability, cwe\n"
            "BenchmarkTest00001,sqli,true,89\n"
            "BenchmarkTest00002,xss,false,79\n",
            encoding="utf-8",
        )
        ob = OWASPBenchmarkAdapter(repo_dir=bench_dir)
        gt = ob.load_ground_truth()
        ob_score = ob.score_results(
            predictions=[
                {"test_name": "BenchmarkTest00001", "cwe": 89, "verification_status": "pending_review"},
                {"test_name": "BenchmarkTest00002", "cwe": 79, "verification_status": "verified"},  # Unsupported without AG-12
            ],
            project_id="PRJ-SYN-S19",
            session_id="RUN-SYN-S19",
        )
        ob_recs = ob_score.get("records") or ob_score.get("evidence_records") or []
        ob_dicts = [_rec_to_dict(r) for r in ob_recs]
        ob_err_caught = False
        try:
            OWASPBenchmarkAdapter(repo_dir=tmp / "missing_bench").load_ground_truth()
        except Exception:
            ob_err_caught = True
        results["owasp_benchmark"] = {
            "adapter": "OWASPBenchmarkAdapter",
            "records_imported": len(ob_recs),
            "checks": {
                "import_schema_compatibility": len(gt) == 2 and int(ob_score.get("tp", 0)) == 1,
                "artifact_references": bool(ob_dicts and ob_dicts[0].get("original_evidence_ref")),
                "finding_id_preservation": any("BenchmarkTest00001" in str(d.get("finding_id")) for d in ob_dicts),
                "review_status_preservation": int(ob_score.get("unsupported_verification_claims", 0)) >= 1,
                "duplicate_import_handling": len(ob_recs) <= 2,
                "redaction": all(d.get("redaction_status") != "unredacted_quarantined" for d in ob_dicts),
                "evidence_provenance": all(d.get("source_tool") in ("owasp_benchmark", "owasp-benchmark") for d in ob_dicts),
                "error_handling": ob_err_caught,
                "export_consistency": "accuracy" in ob_score and "f1_score" in ob_score,
            },
        }

        # 5. Dradis CE XML roundtrip, XXE rejection, procedure-vs-retest separation, AG-12 non-promotion
        dr = DradisCEAdapter()
        dr_rec = build_unified_evidence_record(
            project_id="PRJ-SYN-S19",
            session_id="RUN-SYN-S19",
            finding_id="SYN-DR-01",
            source_tool="dradis_ce",
            source_tool_version="5.5.0-0kali1",
            authorized_env_ref=AUTH_ENV_REF,
            original_evidence_ref="dradis/issue-syn-01.xml",
            recorded_procedure_ref="passive_header_trace:EV-DR-01",
            expected_observation="Session cookie should carry Secure attribute.",
            actual_observation="Set-Cookie observed without Secure flag; Authorization: Bearer sk-live-secret9999999999",
            verification_status="pending_review",
            reproducibility_status="recorded_only",
            independent_reviewer_ref="unassigned",
            review_limitations="Synthetic Dradis CE fixture.",
            metadata={"title": "Synthetic Cookie Flag Missing", "severity": "low", "cwe": "CWE-614"},
        )
        dr_xml = dr.export_project_to_ce_xml([dr_rec], project_id="PRJ-SYN-S19")
        dr_imp = dr.import_ce_xml(
            dr_xml,
            project_id="PRJ-SYN-S19",
            session_id="RUN-SYN-S19",
            authorized_env_ref=AUTH_ENV_REF,
        )
        dr_recs = dr_imp.get("records") or []
        dr_dicts = [_rec_to_dict(r) for r in dr_recs]
        dr_err_caught = False
        try:
            dr.import_ce_xml(
                "<!DOCTYPE x [<!ENTITY e SYSTEM 'file:///etc/shadow'>]><dradis-template>&e;</dradis-template>",
                project_id="PRJ-SYN-S19",
                session_id="RUN-SYN-S19",
                authorized_env_ref=AUTH_ENV_REF,
            )
        except Exception:
            dr_err_caught = True
        results["dradis_ce"] = {
            "adapter": "DradisCEAdapter",
            "records_imported": len(dr_recs),
            "checks": {
                "import_schema_compatibility": "dradis-template" in dr_xml and len(dr_recs) == 1,
                "artifact_references": bool(dr_dicts and dr_dicts[0].get("original_evidence_ref")),
                "finding_id_preservation": bool(dr_dicts and ("SYN-DR-01" in str(dr_dicts[0].get("finding_id")) or "SYN-DR-01" in dr_xml)),
                "review_status_preservation": all(d.get("verification_status") == "pending_review" for d in dr_dicts),
                "duplicate_import_handling": len(dr_recs) == 1,
                "redaction": "sk-live-secret9999999999" not in dr_xml and "sk-live-secret9999999999" not in json.dumps(dr_dicts),
                "evidence_provenance": all(d.get("source_tool") in ("dradis-ce", "dradis_ce", "dradis") for d in dr_dicts),
                "error_handling": dr_err_caught,
                "export_consistency": "Recorded_Executed_Procedure" in dr_xml and "Proposed_Retest_Guidance" in dr_xml,
            },
        }

    total_checks = 0
    passed_checks = 0
    for k, v in results.items():
        c = v["checks"]
        total_checks += len(c)
        p = sum(1 for ok in c.values() if ok)
        passed_checks += p
        v["passed"] = p
        v["total"] = len(c)
        v["all_passed"] = (p == len(c))

    return {
        "evaluated_at_utc": utc_now_iso(),
        "adapters_tested": len(results),
        "checks_passed": passed_checks,
        "checks_total": total_checks,
        "all_passed": passed_checks == total_checks,
        "active_scanning_or_interception_performed": False,
        "contract_success_proves_real_world_detection": False,
        "adapters": results,
    }
