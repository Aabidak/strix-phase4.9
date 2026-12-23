"""Regression tests for report generation, canonical parity, CTF:* resolution, and preview fixes."""
from __future__ import annotations

import json
import sqlite3
from pathlib import Path

from fastapi import FastAPI
from fastapi.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent


def _init_synth_ctf_db(ctf_dir: Path, flag_secret: str) -> None:
    ctf_dir.mkdir(parents=True, exist_ok=True)
    db = ctf_dir / "ctf_state.db"
    con = sqlite3.connect(str(db))
    con.execute(
        """
        CREATE TABLE ctf_challenges (
            challenge_id TEXT PRIMARY KEY,
            title TEXT,
            description TEXT,
            category TEXT,
            target_url TEXT,
            summary TEXT,
            started_at TEXT
        )
        """
    )
    con.execute(
        """
        CREATE TABLE ctf_flag_candidates (
            candidate_id TEXT PRIMARY KEY,
            challenge_id TEXT,
            value TEXT,
            validation_status TEXT,
            supporting_evidence TEXT
        )
        """
    )
    con.execute(
        """
        CREATE TABLE ctf_tool_executions (
            exec_id TEXT PRIMARY KEY,
            challenge_id TEXT,
            evidence_id TEXT,
            command_preview TEXT,
            stdout_preview TEXT
        )
        """
    )
    con.execute(
        """
        CREATE TABLE ctf_evidence (
            evidence_id TEXT PRIMARY KEY,
            challenge_id TEXT,
            kind TEXT,
            source TEXT,
            sha256 TEXT,
            content_preview TEXT,
            file_path TEXT,
            created_at TEXT
        )
        """
    )
    con.execute(
        "INSERT INTO ctf_challenges VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("CH-001", "Benign Sample Exercise", f"desc {flag_secret}", "web", "https://example.invalid/c/CH-001", "summary", "2026-01-01T00:00:00Z"),
    )
    con.execute(
        "INSERT INTO ctf_challenges VALUES (?, ?, ?, ?, ?, ?, ?)",
        ("CH-002", "Rejected Candidate Exercise", "benign", "crypto", "https://example.invalid/c/CH-002", "summary", "2026-01-01T00:00:00Z"),
    )
    con.execute(
        "INSERT INTO ctf_flag_candidates VALUES (?, ?, ?, ?, ?)",
        ("CAND-1", "CH-001", flag_secret, "VALID", f"observed {flag_secret}"),
    )
    con.execute(
        "INSERT INTO ctf_flag_candidates VALUES (?, ?, ?, ?, ?)",
        ("CAND-2", "CH-002", "CTF{synthetic_invalid_sample_12345}", "INVALID", "mismatch"),
    )
    con.execute(
        "INSERT INTO ctf_tool_executions VALUES (?, ?, ?, ?, ?)",
        ("EX-1", "CH-001", "EV-001", "echo sample", f"output {flag_secret}"),
    )
    con.execute(
        "INSERT INTO ctf_evidence VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        ("EV-001", "CH-001", "http", "curl", "a" * 64, "preview", "", "2026-01-01T00:00:00Z"),
    )
    con.commit()
    con.close()


def test_report_designer_isolation_and_fixed_tables() -> None:
    from nexus.doc_platform import report_designer as rd

    assert ".strix" not in str(rd.STRIX_HOME)
    assert ".strix" not in str(rd._doc_state_root())
    src = (ROOT / "nexus" / "doc_platform" / "report_designer.py").read_text(encoding="utf-8")
    assert ".kv-grid {{ width: 100%; table-layout: fixed;" in src
    assert 'table class="rep-table" style="table-layout:fixed;"' in src


def test_canonical_snapshot_ctf_state_db_and_sarif_fallback(tmp_path: Path) -> None:
    from nexus.doc_platform.canonical_snapshot import build_canonical_snapshot

    secret_flag = "CTF{synthetic_token_value_9876543210}"
    ctf_dir = tmp_path / "CTF-SYNTH-1"
    _init_synth_ctf_db(ctf_dir, secret_flag)
    snap = build_canonical_snapshot(project_id="CTF:CTF-SYNTH-1", project_dir=ctf_dir)
    assert len(snap.finding_records) == 2
    by_id = {f.finding_id: f for f in snap.finding_records}
    assert by_id["CH-001"].verification_bucket == "confirmed"
    assert by_id["CH-002"].verification_bucket == "false_positive"
    dumped = json.dumps(snap.model_dump())
    assert secret_flag not in dumped
    assert "CTF{[REDACTED:" in dumped
    assert any(e.evidence_id == "EV-001" for e in snap.evidence_references)

    # SARIF fallback when no SQLite findings exist
    sarif_dir = tmp_path / "NAT-SARIF"
    sarif_dir.mkdir()
    (sarif_dir / "findings.sarif").write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "results": [
                            {
                                "ruleId": "SAMPLE-RULE-1",
                                "level": "error",
                                "message": {"text": "Synthetic header issue"},
                                "locations": [{"physicalLocation": {"artifactLocation": {"uri": "/health"}}}],
                            }
                        ]
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    snap_s = build_canonical_snapshot(project_id="NATIVE:NAT-SARIF", project_dir=sarif_dir)
    assert len(snap_s.finding_records) == 1
    assert snap_s.finding_records[0].finding_id == "SAMPLE-RULE-1"
    assert snap_s.finding_records[0].verification_bucket == "unverified"


def test_doc_api_router_resolves_ctf_workspace(tmp_path: Path, monkeypatch) -> None:
    proj_root = tmp_path / "ctf_projects"
    _init_synth_ctf_db(proj_root / "CTF-SYNTH-WS", "CTF{synthetic_ws_token_abcdef012345}")
    monkeypatch.setenv("STRIX_PROJECTS_ROOT", str(proj_root))
    monkeypatch.setenv("STRIX_P66_DOC_STATE_ROOT", str(tmp_path / "doc_state"))

    from nexus.doc_platform.api_router import GenerateDocRequest, create_p66_documentation_router

    req = GenerateDocRequest(project_id="CTF:CTF-SYNTH-WS", include_sarif=True)
    assert req.include_sarif is True

    app = FastAPI()
    app.include_router(create_p66_documentation_router())
    client = TestClient(app)

    r_f = client.get("/api/docs/designer/project/CTF%3ACTF-SYNTH-WS/findings")
    assert r_f.status_code == 200, r_f.text
    assert r_f.json()["findings_count"] == 2

    r_w = client.get("/api/docs/project/CTF%3ACTF-SYNTH-WS/workspace")
    assert r_w.status_code == 200, r_w.text
    assert len(r_w.json()["snapshot"]["finding_records"]) == 2


def test_ui_reports_preview_download_and_hygiene(tmp_path: Path, monkeypatch) -> None:
    import nexus.enterprise_ui_api as ui_api

    fake_home = tmp_path / "strix_home"
    rep_dir = fake_home / "reports"
    ver_dir = rep_dir / "versions"
    ver_dir.mkdir(parents=True)
    (rep_dir / ".hidden.sig.json").write_text("{}", encoding="utf-8")
    (ver_dir / "internal_manifest.json").write_text("{}", encoding="utf-8")
    html_big = "<!doctype html><html><body>" + ("<p>sample</p>" * 4000) + "</body></html>"
    (rep_dir / "sample_report.html").write_text(html_big, encoding="utf-8")
    (rep_dir / "sample_report.pdf").write_bytes(b"%PDF-1.4\n%synthetic\n")

    monkeypatch.setattr(ui_api, "STRIX_HOME", fake_home)
    monkeypatch.delenv("STRIX_CTF_DESKTOP_DIR", raising=False)

    app = FastAPI()
    app.include_router(ui_api.create_enterprise_ui_router())
    client = TestClient(app)

    r_list = client.get("/api/ui/reports")
    assert r_list.status_code == 200
    items = r_list.json()["reports"]
    names = [x["name"] for x in items]
    assert ".hidden.sig.json" not in names
    assert "internal_manifest.json" not in names
    assert "sample_report.html" in names
    assert "sample_report.pdf" in names
    pdf_row = next(x for x in items if x["name"] == "sample_report.pdf")
    assert pdf_row["previewable"] is True
    assert pdf_row["source_group"] == "project_deliverable"

    r_html = client.get("/api/ui/reports/preview", params={"rel_path": "reports/sample_report.html"})
    assert r_html.status_code == 200
    assert len(r_html.json()["content"]) > 32000
    assert r_html.json()["truncated"] is False

    r_pdf = client.get("/api/ui/reports/preview", params={"rel_path": "reports/sample_report.pdf"})
    assert r_pdf.status_code == 200
    assert r_pdf.json()["format"] == "PDF"
    assert "/api/ui/reports/download?" in r_pdf.json()["inline_url"]

    r_dl = client.get("/api/ui/reports/download", params={"rel_path": "reports/sample_report.pdf", "inline": "1"})
    assert r_dl.status_code == 200
    assert r_dl.content.startswith(b"%PDF")
    assert r_dl.headers.get("x-content-type-options") == "nosniff"
    assert "default-src 'none'" in (r_dl.headers.get("content-security-policy") or "")

    r_trav = client.get("/api/ui/reports/preview", params={"rel_path": "reports/../etc/passwd"})
    assert r_trav.status_code == 400


def test_frontend_preview_and_cache_buster_contracts() -> None:
    docs_js = (ROOT / "enterprise_ui" / "docs-studio.js").read_text(encoding="utf-8")
    rd_js = (ROOT / "enterprise_ui" / "report-designer.js").read_text(encoding="utf-8")
    app_js = (ROOT / "enterprise_ui" / "app.js").read_text(encoding="utf-8")
    idx_html = (ROOT / "enterprise_ui" / "index.html").read_text(encoding="utf-8")

    assert 'data-leg-prev="${esc(rp)}"' in docs_js
    assert "legacyReps[Number(" not in docs_js
    assert 'ifr.setAttribute("sandbox", "")' in docs_js
    assert "window.StrixMarkdownPreview = { toHtml: renderSafeMarkdownHtml };" in docs_js
    assert "state.docsInitialPdfDocId" in docs_js
    assert "ctf_writeups" in docs_js and "otherDeliverableRows" in docs_js
    assert "report-designer.js?v=1.0.7" in docs_js

    assert "max_detailed_findings: 250," in rd_js
    assert 'id="rd-max-detailed"' in rd_js

    assert 'data-rep-prev="${esc(r.rel_path)}"' in app_js
    assert "docs-studio.js?v=1.0.7" in app_js
    assert "window.StrixMarkdownPreview" in app_js
    assert "app.js?v=1.0.7" in idx_html
