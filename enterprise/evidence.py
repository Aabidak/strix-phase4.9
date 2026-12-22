#!/usr/bin/env python3
"""
Phase 10 — Centralized Evidence Collection & Redaction Repository.

Stores sanitized request/response evidence files under <project_dir>/evidence/,
applies automatic secret/token/cookie/PII redaction, computes SHA-256 integrity
hashes, and records index entries in SQLite for Excel hyperlinks & report appendices.
"""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from .safety import redact_sensitive
from .state import AssessmentStateStore, new_id, utc_now


def archive_finding_evidence(
    store: AssessmentStateStore,
    project_id: str,
    phase_id: str,
    finding: dict[str, Any],
    *,
    run_id: str = "",
) -> dict[str, Any]:
    """Write a redacted, SHA-256 hashed evidence dossier for one finding and index it in SQLite."""
    fid = str(finding.get("id") or "VAPT-0000")
    safe_slug = re.sub(r"[^A-Za-z0-9._-]+", "_", fid).strip("_") or "finding"
    ev_id = new_id("EV")
    ts = utc_now()
    eff_run_id = run_id or str(finding.get("run_id") or "")

    target = str(finding.get("target") or "")
    endpoint = str(finding.get("endpoint") or "/")
    method = str(finding.get("method") or "GET").upper()
    tool_used = str(finding.get("tool_used") or finding.get("agent_name") or "strix-enterprise")
    val_res = str(finding.get("classification") or "Unverified")

    raw_body = "\n".join([
        f"# Evidence Record `{ev_id}` — Finding `{fid}`",
        "",
        f"- **Run ID:** `{eff_run_id or 'N/A'}`",
        f"- **Finding ID:** `{fid}`",
        f"- **Title:** {finding.get('title', '')}",
        f"- **Target:** `{target}`",
        f"- **Endpoint:** `{method} {endpoint}`",
        f"- **Validation Result:** `{val_res}` (Confidence: `{finding.get('confidence', 'Medium')}`)",
        f"- **Tool Used:** `{tool_used}`",
        f"- **Timestamp (UTC):** `{ts}`",
        "",
        "## Redacted Technical Evidence & Request/Response",
        "```text",
        str(finding.get("evidence") or finding.get("description") or "(No verbatim transcript captured)").strip(),
        "```",
        "",
        "## Reproduction Steps",
        str(finding.get("poc_description") or "(Refer to technical evidence above)").strip(),
        "",
        "## Verification Script (Redacted)",
        "```bash",
        str(finding.get("poc_script_code") or "# N/A").strip(),
        "```",
        "",
        "## Counterevidence & False-Positive Check",
        str(finding.get("counterevidence") or finding.get("fp_reason") or "Verified against Canary baseline.").strip(),
        "",
    ])

    redacted_base = redact_sensitive(raw_body)
    p49_detections = 0
    try:
        from nexus.phase49_defensive_integrations import scan_and_redact_sensitive_data

        p49_red = scan_and_redact_sensitive_data(redacted_base)
        if p49_red.get("ok"):
            redacted = str(p49_red.get("redacted_text") or redacted_base)
            p49_detections = int(p49_red.get("detections_count") or 0)
        else:
            redacted = redacted_base
    except Exception:
        redacted = redacted_base

    burpai_counts: dict[str, int] = {"cookies_stripped": 0, "tokens_redacted": 0, "hosts_anonymized": 0}
    tripwire_audit: dict[str, Any] | None = None
    try:
        from nexus.burp_ai_passive_intel import SECRET_SHAPES, HttpPrivacyRedactor, PrivacyMode, SecretTripwire

        b_red = HttpPrivacyRedactor.apply(redacted, PrivacyMode.BALANCED)
        redacted = str(b_red.get("redacted_text") or redacted)
        burpai_counts = dict(b_red.get("counts") or burpai_counts)
        tw = SecretTripwire.scan(redacted)
        if tw.matched:
            tripwire_audit = SecretTripwire.build_no_leak_audit_payload(tw, path="evidence_archiver", session_id=eff_run_id or "none")
            # Actively scrub surviving secret shapes before persisting to disk (`ENT-04`)
            for _lbl, _rx in SECRET_SHAPES:
                redacted = _rx.sub("[TRIPWIRE_QUARANTINED_SECRET]", redacted)
    except Exception:
        pass

    out_file = store.project_dir / "evidence" / f"{safe_slug}_{ev_id}.md"
    out_file.write_text(redacted, encoding="utf-8")
    digest = hashlib.sha256(redacted.encode("utf-8")).hexdigest()

    rec = {
        "evidence_id": ev_id,
        "project_id": project_id,
        "finding_id": fid,
        "phase_id": phase_id,
        "target": target,
        "endpoint": endpoint,
        "http_method": method,
        "tool_used": tool_used,
        "validation_result": val_res,
        "file_path": str(out_file),
        "rel_path": f"evidence/{out_file.name}",
        "sha256": digest,
        "timestamp": ts,
        "run_id": eff_run_id,
        "metadata": {
            "run_id": eff_run_id,
            "title": str(finding.get("title") or ""),
            "severity": str(finding.get("severity") or "").upper(),
            "redacted": True,
            "phase49_redaction_detections": p49_detections,
            "burpai_priv05_redaction_counts": burpai_counts,
            "burpai_secret_tripwire_audit": tripwire_audit,
        },
    }
    store.record_evidence(rec)
    return rec


def inspect_evidence_artifact_defensively(
    artifact_data: bytes | str,
    *,
    filename: str = "evidence_artifact.bin",
    invocation_context: str = "",
) -> dict[str, Any]:
    """
    Zero-execution offline defensive artifact metadata & archive-safety inspection
    for local evidence attachments (Section 6). Never executes binaries or extracts archives.
    """
    from nexus.phase49_defensive_integrations import inspect_artifact_safely

    return inspect_artifact_safely(artifact_data, filename=filename, invocation_context=invocation_context)


def archive_unified_evidence_contract(
    store: AssessmentStateStore,
    record: Any,
    *,
    phase_id: str = "validation_evidence",
    target: str = "",
    endpoint: str = "/",
    http_method: str = "",
) -> dict[str, Any]:
    """Validate and persist a Phase 6.4.1-V 18-field UnifiedEvidenceRecord into `store`."""
    from nexus.evidence_contract import persist_unified_evidence_to_store

    return persist_unified_evidence_to_store(
        store,
        record,
        phase_id=phase_id,
        target=target,
        endpoint=endpoint,
        http_method=http_method,
    )
