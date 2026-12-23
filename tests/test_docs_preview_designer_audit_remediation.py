"""Regression & security tests for STRIX CTF Documentation, Browser Preview & Report Designer remediation."""
from __future__ import annotations

import json
import os
import sqlite3
import sys
import tempfile
import time
import zipfile
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))


def _make_sample_snapshot(num_findings: int = 4, *, include_secrets: bool = True):
    from nexus.doc_platform.canonical_snapshot import (
        CanonicalEvidenceRef,
        CanonicalFindingRecord,
        CanonicalReportSnapshot,
    )

    findings = []
    ev_refs = []
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    ver_counts = {"confirmed": 0, "unverified": 0, "inconclusive": 0, "false_positive": 0, "interrupted_review": 0}
    sevs = ("critical", "high", "medium", "low", "info")
    vers = ("confirmed", "unverified", "inconclusive", "false_positive")

    for i in range(num_findings):
        sev = sevs[i % len(sevs)]
        ver = vers[i % len(vers)]
        sev_counts[sev] += 1
        ver_counts[ver] += 1
        sec_bit = (
            " sk_live_TESTONLY999999999999 nvapi-TESTONLY1234567890abcdef gsk_TESTONLY1234567890abcdef CTF{synth_secret_token_99}"
            if (include_secrets and i == 0)
            else ""
        )
        xss_bit = ' <script>alert(1)</script><img src=x onerror=alert(2)>' if (include_secrets and i == 0) else ""
        findings.append(
            CanonicalFindingRecord(
                finding_id=f"FND-{i+1:04d}",
                title=f"Synthetic Finding {i+1}{xss_bit}",
                severity=sev,
                original_severity=sev,
                calibrated_severity=sev,
                review_status="verified" if ver == "confirmed" else ver,
                verification_bucket=ver,
                cwe=f"CWE-{79 + (i % 10)}",
                affected_component=f"https://lab.local/api/v1/resource/{'long' * 15}/{i+1}",
                http_method="GET",
                technical_description=f"Detailed synthetic description for finding {i+1}.{sec_bit}",
                recorded_observations=f"HTTP 200 observed.\n```\ninner fence {i+1}\n```{sec_bit}",
                poc_description=f"Step 1: Send request {i+1}.",
                poc_script_code=f"curl -s https://lab.local/item/{i+1}{sec_bit}",
                remediation_guidance=f"Apply strict validation for finding {i+1}.",
                evidence_references=[f"EV-{i+1:04d}"],
                ag12_seal_present=(ver == "confirmed"),
                independent_reviewer_attribution="AG-12" if ver == "confirmed" else "pending",
            )
        )
        ev_refs.append(
            CanonicalEvidenceRef(
                evidence_id=f"EV-{i+1:04d}",
                finding_id=f"FND-{i+1:04d}",
                source_tool="httpx",
                original_evidence_ref=f"evidence/ev_{i+1}.json",
                file_path=f"evidence/ev_{i+1}.json",
                integrity_state="intact",
                sha256=f"{i+1:064x}",
                captured_at_utc="2026-12-23T10:00:00+00:00",
            )
        )

    return CanonicalReportSnapshot(
        project_id="PRJ-UNIT-TEST",
        assessment_run_id="RUN-UNIT-01",
        report_id="RPT-UNIT-01",
        document_version=1,
        created_at_utc="2026-12-23T10:00:00+00:00",
        snapshot_sha256="a" * 64,
        finding_records=findings,
        evidence_references=ev_refs,
        severity_distribution=sev_counts,
        verification_distribution=ver_counts,
        synthetic_demonstration=True,
    )


def test_svg_sanitizer_blocks_scripts_foreign_object_xxe_and_external_href():
    from nexus.doc_platform.pdf_renderer import sanitize_svg_fragment

    xxe = '<!DOCTYPE svg [<!ENTITY xxe SYSTEM "file:///etc/passwd">]><svg>&xxe;</svg>'
    assert sanitize_svg_fragment(xxe) == ""

    dirty = (
        '<svg xmlns="http://www.w3.org/2000/svg" onload="alert(1)">'
        '<script>alert(2)</script>'
        '<foreignObject><div>evil</div></foreignObject>'
        '<a href="javascript:alert(3)"><text x="1" y="1">ok</text></a>'
        '<rect x="0" y="0" width="10" height="10" fill="#123456" style="background:url(http://evil/x)"/>'
        '</svg>'
    )
    clean = sanitize_svg_fragment(dirty)
    assert "script" not in clean.lower()
    assert "foreignobject" not in clean.lower()
    assert "onload" not in clean.lower()
    assert "javascript:" not in clean.lower()
    assert "http://evil" not in clean.lower()
    assert "<rect" in clean


def test_secret_and_flag_redaction_patterns():
    from nexus.enterprise_p65.rbac_and_audit import redact_text_with_hash_tag
    from nexus.doc_platform.report_designer import _red

    sample = "sk_live_TESTKEY1234567890 nvapi-TESTKEY1234567890abcdef gsk_TESTKEY1234567890abcdef CTF{real_secret_flag_value}"
    red1 = redact_text_with_hash_tag(sample)
    red1_s = red1[0] if isinstance(red1, tuple) else str(red1)
    assert "sk_live_TESTKEY" not in red1_s
    assert "nvapi-TESTKEY" not in red1_s
    assert "gsk_TESTKEY" not in red1_s

    red2 = _red(sample, max_len=0)
    assert "real_secret_flag_value" not in red2
    assert "CTF{[REDACTED:" in red2


def test_css_escape_page_rules():
    from nexus.doc_platform.pdf_renderer import _css_escape_str

    raw = 'Hello "world"\\test\nline2'
    esc = _css_escape_str(raw)
    assert "\n" not in esc
    assert '\\"' in esc
    assert "\\\\" in esc


def test_all_10_templates_and_new_controls_html_and_markdown():
    from nexus.doc_platform.report_designer import (
        REPORT_DESIGNER_TEMPLATES,
        ReportDesignConfig,
        filter_snapshot_for_design,
        render_designer_html,
        render_designer_markdown,
    )

    snap = _make_sample_snapshot(6, include_secrets=True)
    assert len(REPORT_DESIGNER_TEMPLATES) == 10

    for tpl_id in REPORT_DESIGNER_TEMPLATES:
        cfg = ReportDesignConfig(
            template_id=tpl_id,
            report_subtitle_override="Custom QA Subtitle",
            secondary_color="#223344",
            table_align="center",
            logo_placement="header_only",
            chart_style="stacked_pill",
            paragraph_align="right",
        )
        html_res = render_designer_html(snap, cfg)
        html = html_res["html"]
        assert "<script>alert(1)</script>" not in html
        assert "sk_live_TESTONLY" not in html
        assert "nvapi-TESTONLY" not in html
        assert "synth_secret_token_99" not in html
        assert "Custom QA Subtitle" in html

        md_res = render_designer_markdown(snap, cfg)
        md = md_res["markdown"]
        assert "Custom QA Subtitle" in md
        assert "synth_secret_token_99" not in md
        assert "sk_live_TESTONLY" not in md
        assert "````text" in md  # 4-backtick fence wraps inner triple-backtick observations!

    # Empty selected_finding_ids MUST return 0 findings, not all findings
    empty_cfg = ReportDesignConfig(selected_finding_ids=[])
    filtered = filter_snapshot_for_design(snap, empty_cfg)
    assert len(filtered.finding_records) == 0


def test_all_9_exports_manifest_verification_and_evidence_blocking():
    from nexus.artex_p610.defensive_guards import verify_bundle_manifest_ro
    from nexus.doc_platform.report_designer import (
        ReportDesignConfig,
        ReportDesignerService,
        _sha256_file,
        build_evidence_pack_zip,
        verify_signed_designer_manifest,
    )

    with tempfile.TemporaryDirectory() as td:
        tdir = Path(td)
        pdir = tdir / "PRJ-UNIT-TEST"
        ev_dir = pdir / "evidence"
        ev_dir.mkdir(parents=True)
        (ev_dir / "ev_1.json").write_text(json.dumps({"token": "sk_live_BLOCKME1234567890", "ok": True}), encoding="utf-8")
        (ev_dir / "ev_2.env").write_text("SECRET=should_never_be_packaged", encoding="utf-8")
        (ev_dir / "ev_3.db").write_bytes(b"SQLite format 3\x00dummy")

        snap = _make_sample_snapshot(4, include_secrets=True)
        # Point ev_2 and ev_3 to blocked files
        snap.evidence_references[1] = snap.evidence_references[1].model_copy(update={"file_path": "evidence/ev_2.env"})
        snap.evidence_references[2] = snap.evidence_references[2].model_copy(update={"file_path": "evidence/ev_3.db"})

        svc = ReportDesignerService(state_root=tdir / "doc_state")
        cfg = ReportDesignConfig(template_id="enterprise_executive", profile_id="complete_technical")

        prev = svc.generate_preview(
            project_id="PRJ-UNIT-TEST",
            project_dir=pdir,
            config=cfg,
            findings_override=[f.model_dump() for f in snap.finding_records],
            synthetic_demonstration=True,
        )
        pid_prev = prev["preview_id"]

        # Exact PDF SHA-256 parity
        p_pdf, _, _, pdf_meta = svc.export_artifact(pid_prev, "pdf")
        assert _sha256_file(p_pdf) == prev["pdf_sha256"]
        assert pdf_meta["parity_with_preview"] is True

        # Check all 9 formats
        for fmt in ("pdf", "docx", "html", "md", "json", "sarif", "evidence_zip", "manifest", "bundle_zip"):
            out_p, mime, fname, _ = svc.export_artifact(pid_prev, fmt)
            assert out_p.is_file() and out_p.stat().st_size > 20, f"{fmt} missing or empty"
            assert fname

        # Verify signed manifest standalone
        p_mf, _, _, _ = svc.export_artifact(pid_prev, "manifest")
        from nexus.enterprise_p65.evidence_assurance import Ed25519KeyManager
        from nexus.doc_platform.lifecycle_engine import _default_key_dir
        km = Ed25519KeyManager(_default_key_dir(tdir / "doc_state"))
        mf_ver = verify_signed_designer_manifest(p_mf, key_manager=km)
        assert mf_ver["valid"] is True

        # Verify bundle_zip passes verify_bundle_manifest_ro()
        p_bnd, _, _, bmeta = svc.export_artifact(pid_prev, "bundle_zip")
        assert bmeta["formats"] == 8
        ro_bnd = verify_bundle_manifest_ro(p_bnd)
        assert ro_bnd["valid"] is True, f"bundle_zip invalid: {ro_bnd}"

        # Verify evidence_zip blocks .env/.db and passes verify_bundle_manifest_ro()
        ev_zip_p = tdir / "ev_check.zip"
        ev_info = build_evidence_pack_zip(snap, ev_zip_p, project_dir=pdir, state_root=tdir / "doc_state")
        assert "ev_2.env" in ev_info["blocked_sensitive_files"]
        assert "ev_3.db" in ev_info["blocked_sensitive_files"]
        ro_ev = verify_bundle_manifest_ro(ev_zip_p)
        assert ro_ev["valid"] is True, f"evidence_zip invalid: {ro_ev}"
        with zipfile.ZipFile(ev_zip_p, "r") as zf:
            names = zf.namelist()
            assert not any(n.endswith(".env") or n.endswith(".db") for n in names)
            if "artifacts/001_ev_1.json" in names:
                parsed = json.loads(zf.read("artifacts/001_ev_1.json").decode("utf-8"))
                assert "sk_live_BLOCKME" not in json.dumps(parsed)

        # Disk mtime invalidation test
        (pdir / "vulnerabilities.json").write_text("[]", encoding="utf-8")
        s1 = svc.mint_or_get_snapshot("PRJ-UNIT-TEST", pdir)
        time.sleep(0.02)
        (pdir / "vulnerabilities.json").write_text(json.dumps([{"id": "V1", "title": "Updated"}]), encoding="utf-8")
        s2 = svc.mint_or_get_snapshot("PRJ-UNIT-TEST", pdir)
        assert s1["snapshot_id"] != s2["snapshot_id"]
        svc.cleanup_all_temp()


def test_ctf_helpers_safe_fence_split_and_home():
    from ctf.session_documentation import _safe_md_fence, _mask_ctf_tokens_in_text
    from desktop_sync import _resolve_ctf_home_safe

    fenced = _safe_md_fence("```bash\necho hi\n```", lang="markdown")
    assert fenced.startswith("````markdown\n")
    assert fenced.endswith("\n````")
    assert "real_tok" not in _mask_ctf_tokens_in_text("Found CTF{real_tok_abc123}")
    assert "lower_flag_99" not in _mask_ctf_tokens_in_text("Found ctf{lower_flag_99}")
    css_sample = "body{margin:0;color:#111} regex a{12,}"
    assert _mask_ctf_tokens_in_text(css_sample) == css_sample
    assert not str(_resolve_ctf_home_safe()).rstrip("/").endswith("/.strix")
    # Confirm _split_vuln_md_sections is defined in desktop_sync and avoids triplication
    ds_src = (REPO_ROOT / "desktop_sync.py").read_text(encoding="utf-8")
    assert "def _split_vuln_md_sections(" in ds_src
    assert 'expanduser("~/.strix"' not in ds_src
    assert "expanduser('~/.strix'" not in ds_src


def test_weasyprint_blocks_external_http_url():
    from nexus.doc_platform.pdf_renderer import _offline_url_fetcher

    with pytest.raises(ValueError):
        _offline_url_fetcher("https://example.com/pixel.png")
    with pytest.raises(ValueError):
        _offline_url_fetcher("file:///etc/passwd")


def test_api_archive_standby_and_native_ids(monkeypatch):
    from nexus.artex_p610.visual_intelligence_api import build_docs_archive_summary

    standby = build_docs_archive_summary("", allowed_projects=["*"])
    assert standby["project_id"] == "Standby"
    assert standby["staleness"]["status"] == "STANDBY"
    assert "bundle_zip" in standby["retention_policy"]["supported_export_formats"]
    assert standby["project_documents"] == []


def test_post_qa_vendor_split_root_archive_unauth_and_topbar_unknown_guards(tmp_path, monkeypatch):
    import importlib
    from fastapi import FastAPI
    from fastapi.testclient import TestClient

    # 1. Split-root VENDOR_ROOT resolves to repo enterprise_ui/vendor even when STRIX_CTF_HOME lacks it
    monkeypatch.setenv("STRIX_CTF_HOME", str(tmp_path))
    monkeypatch.delenv("STRIX_UI_DIR", raising=False)
    monkeypatch.delenv("STRIX_REQUIRE_RBAC", raising=False)
    import nexus.doc_platform.api_router as api_router_mod
    importlib.reload(api_router_mod)
    assert api_router_mod.VENDOR_ROOT == (REPO_ROOT / "enterprise_ui" / "vendor")

    app_vendor = FastAPI()
    app_vendor.include_router(api_router_mod.create_p66_documentation_router())
    tc_v = TestClient(app_vendor)
    for asset in ("pdfjs/pdf.min.mjs", "pdfjs/pdf.worker.min.mjs", "echarts/echarts.min.js"):
        r = tc_v.get(f"/api/docs/vendor/{asset}")
        assert r.status_code == 200, f"vendor {asset} returned {r.status_code}"
        assert r.headers.get("x-content-type-options") == "nosniff"

    # 2. Unauthenticated single-operator localhost GET /api/p610/docs/archive returns 200 (never NoneType 500)
    from nexus.artex_p610.visual_intelligence_api import register_artex_p610_routes

    app_p610 = FastAPI()
    register_artex_p610_routes(app_p610)
    tc_p = TestClient(app_p610)
    for q in ("", "UNKNOWN"):
        r = tc_p.get(f"/api/p610/docs/archive?project_id={q}")
        assert r.status_code == 200, f"archive?project_id={q} returned {r.status_code}: {r.text[:200]}"
    r_missing = tc_p.get("/api/p610/docs/archive?project_id=PRJ-NONE")
    assert r_missing.status_code == 404, f"archive?project_id=PRJ-NONE returned {r_missing.status_code}: {r_missing.text[:200]}"
    # Also ensure non-standby existing project dir WITH state.db(source_tool) returns 200 without auth header
    import sqlite3
    proj_dir = tmp_path / "ctf_projects" / "PRJ-UNAUTH-CHECK"
    proj_dir.mkdir(parents=True, exist_ok=True)
    con_ev = sqlite3.connect(str(proj_dir / "state.db"))
    con_ev.execute(
        "CREATE TABLE evidence_records (evidence_id TEXT, project_id TEXT, finding_id TEXT, "
        "source_tool TEXT, file_path TEXT, sha256 TEXT, timestamp TEXT)"
    )
    con_ev.execute(
        "INSERT INTO evidence_records VALUES ('EV-1','PRJ-UNAUTH-CHECK','F-1','curl','evidence/a.txt','abc123','2026-12-23T00:00:00+00:00')"
    )
    con_ev.commit()
    con_ev.close()
    monkeypatch.setenv("STRIX_PROJECTS_ROOT", str(tmp_path / "ctf_projects"))
    monkeypatch.setenv("STRIX_P66_DOC_STATE_ROOT", str(tmp_path / "doc_platform"))
    monkeypatch.setenv("STRIX_DOC_PLATFORM_ROOT", str(tmp_path / "doc_platform"))
    r_real = tc_p.get("/api/p610/docs/archive?project_id=PRJ-UNAUTH-CHECK")
    assert r_real.status_code == 200, f"archive?project_id=PRJ-UNAUTH-CHECK returned {r_real.status_code}: {r_real.text[:200]}"
    assert r_real.json()["evidence_attachments"]["items"][0]["tool_used"] == "curl"

    # 3. Topbar UNKNOWN label filtering and mobile .rd-canvas-stage wrapping guards
    app_js = (REPO_ROOT / "enterprise_ui" / "app.js").read_text(encoding="utf-8")
    rd_js = (REPO_ROOT / "enterprise_ui" / "report-designer.js").read_text(encoding="utf-8")
    assert "cleanLbl" in app_js and "cleanOptLbl" in app_js
    assert ".rd-canvas-stage > * { max-width: 100%; overflow-wrap: anywhere; }" in rd_js
