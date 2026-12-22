#!/usr/bin/env python3
"""
Section-13 9-Category Classifier for Unresolved Web-263 Challenges.

Reads `logs/bench_web263.json` and `logs/bench_web263_llm_assisted.json` (plus an
optional non-disruptive `GET` metadata check on `/c/<id>/` via `--probe-live`).
Never reads answer keys, flag registries, or solution scripts.

Separates `strix_ctf_software_scope` from `educational_lab_design_recommendations`
and passes output through `assert_zero_live_secrets()` before writing
`logs/web263_unresolved_classification.json`.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import html as html_lib
import json
from pathlib import Path
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from intelligence.report_generator import assert_zero_live_secrets  # noqa: E402

SECTION_13_CATEGORIES: tuple[str, ...] = (
    "missing_challenge_information",
    "defective_educational_fixture",
    "unsupported_workflow",
    "provider_unavailable",
    "rate_or_quota_limitation",
    "incorrect_evidence_interpretation",
    "tool_dependency_problem",
    "verification_failure",
    "other_confirmed_software_defect",
)

SECTION_10_CATEGORIES: tuple[str, ...] = (
    "missing_educational_information",
    "undocumented_required_inputs",
    "defective_challenge_fixtures",
    "unsupported_workflow",
    "tool_dependency_problems",
    "incorrect_evidence_interpretation",
    "incorrect_specialist_selection",
    "provider_or_quota_interruption",
    "verification_failure",
    "other_reproducible_implementation_defect",
)

_FORM_TAG_RX = re.compile(r"<form\b([^>]*)>([\s\S]*?)</form>", re.I)
_ATTR_ACTION_RX = re.compile(r"""\baction\s*=\s*['"]([^'"]*)['"]""", re.I)
_INPUT_FIELD_RX = re.compile(r"""<(?:input|textarea|select)\b[^>]*\bname\s*=\s*['"]([^'"]+)['"]""", re.I)
_DECL_POST_PAIR_RX = re.compile(
    r"""<code[^>]*>\s*POST\s*</code>\s*<code[^>]*>\s*(/[^<\s]+)\s*</code>""",
    re.I,
)
_DECL_POST_SINGLE_RX = re.compile(
    r"""<code[^>]*>\s*POST\s+(/c/[^<\s]+|/[^<\s]+)\s*</code>""",
    re.I,
)
_TEXP_BODY_RX = re.compile(r"""<textarea\b[^>]*\bid\s*=\s*['"]tExpBody['"][^>]*>([\s\S]*?)</textarea>""", re.I)
_VALIDATION_HINT_RX = re.compile(
    r"\b(required|missing|expected|invalid|schema|field|parameter|must be|provide|unknown field|validation)\b",
    re.I,
)

_UNSUPPORTED_WORKFLOW_CATEGORIES = frozenset(
    {
        "WebSocket security",
        "Race conditions",
        "OAuth, SAML and OpenID Connect",
        "File upload security",
        "AI application security",
        "Web cache security",
    }
)

_DEPENDENCY_ERR_RX = re.compile(
    r"(modulenotfounderror|importerror|no module named|playwright|chromium|binary not found|dependency)",
    re.I,
)
_QUOTA_ERR_RX = re.compile(r"(429|rate.?limit|quota|exhausted|cooldown|resource_exhausted)", re.I)
_ENDPOINT_DECL_RX = re.compile(
    r"(<form\b|<(?:a|script|link)\b[^>]+(?:href|src)\s*=|<code[^>]*>\s*(?:GET|POST|PUT|PATCH|DELETE|WS|/)|fetch\s*\(|websocket|ws://|graphql)",
    re.I,
)
_INSTRUCTION_RX = re.compile(
    r"(objective|goal|instruction|challenge|endpoint|api|submit|parameter|header|cookie|token|audit|inspect|upload|login|register|query|cwe-\d+)",
    re.I,
)


def _extract_non_instance_forms_and_posts(body: str) -> tuple[bool, bool, list[str]]:
    has_non_inst_form = False
    has_non_inst_form_fields = False
    for attrs, inner in _FORM_TAG_RX.findall(body):
        act_m = _ATTR_ACTION_RX.search(attrs)
        action = act_m.group(1).strip() if act_m else ""
        if "/_instance/" in action:
            continue
        has_non_inst_form = True
        if _INPUT_FIELD_RX.search(inner):
            has_non_inst_form_fields = True
    post_eps: list[str] = []
    for rx in (_DECL_POST_PAIR_RX, _DECL_POST_SINGLE_RX):
        for ep in rx.findall(body):
            ep_clean = html_lib.unescape(ep.strip())
            if "/_instance/" in ep_clean or not ep_clean.startswith("/"):
                continue
            if ep_clean not in post_eps:
                post_eps.append(ep_clean)
    return has_non_inst_form, has_non_inst_form_fields, post_eps


def _check_texpbody_example(body: str) -> tuple[bool, bool]:
    m = _TEXP_BODY_RX.search(body)
    if m is None:
        return False, False
    inner = html_lib.unescape(m.group(1)).strip()
    if not inner:
        return True, False
    try:
        parsed = json.loads(inner)
        has_keys = bool(isinstance(parsed, dict) and len(parsed) > 0) or bool(isinstance(parsed, list) and len(parsed) > 0)
        return True, has_keys
    except (json.JSONDecodeError, ValueError):
        return True, bool(re.search(r'"[^"]+"\s*:', inner))


def _check_specialist_assignment(row: Mapping[str, Any]) -> dict[str, Any]:
    """Check optional specialist/category assignment consistency via team_builder and classification_engine."""
    out: dict[str, Any] = {
        "checked": False,
        "mismatch": False,
        "reason": "",
        "expected_primary_category": "",
        "expected_specialist_ids": [],
    }
    raw_spec = str(row.get("primary_specialist_id") or row.get("specialist_id") or "").strip()
    assigned_cat = str(row.get("assigned_category") or row.get("category") or "").strip()
    title = str(row.get("title") or "")
    description = str(row.get("description") or "")
    try:
        from intelligence.classification_engine import ChallengeClassificationEngine
        from intelligence.team_builder import DynamicTeamSelector

        out["checked"] = True
        cls_res = ChallengeClassificationEngine().classify(title=title, description=description) if (title or description) else {}
        expected_cat = str(cls_res.get("primary_category") or "")
        expected_ctf_cat = str(cls_res.get("primary_ctf_category") or "")
        conf = float(cls_res.get("confidence") or 0.0)
        out["expected_primary_category"] = expected_ctf_cat or expected_cat

        team_cat = expected_ctf_cat or "web_exploitation"
        team = DynamicTeamSelector().build_team(
            challenge_id=str(row.get("challenge_id") or "LAB"),
            primary_category=team_cat,
        )
        member_ids = [
            str(getattr(m, "specialist_id", "") or getattr(m, "member_id", "") or "")
            for m in (getattr(team, "members", None) or [])
        ]
        lead_id = str(getattr(team, "lead_id", "") or getattr(team, "primary_specialist_id", "") or "")
        if lead_id and lead_id not in member_ids:
            member_ids.insert(0, lead_id)
        out["expected_specialist_ids"] = [x for x in member_ids if x][:10]

        if raw_spec and out["expected_specialist_ids"] and raw_spec not in out["expected_specialist_ids"]:
            out["mismatch"] = True
            out["reason"] = (
                f"Assigned specialist '{raw_spec}' is not in recommended team "
                f"{out['expected_specialist_ids'][:5]} for category '{team_cat}'."
            )
        elif (
            row.get("assigned_category")
            and expected_ctf_cat
            and conf >= 0.75
            and assigned_cat.lower() not in (expected_cat.lower(), expected_ctf_cat.lower())
        ):
            out["mismatch"] = True
            out["reason"] = (
                f"Assigned category '{assigned_cat}' disagrees with classifier prediction "
                f"'{expected_ctf_cat}' (confidence={conf:.2f})."
            )
    except Exception as exc:
        out["reason"] = f"check_skipped:{type(exc).__name__}"
    return out


def probe_challenge_metadata(
    challenge_id: str,
    *,
    base_url: str = "http://127.0.0.1:8088",
    timeout: float = 2.5,
) -> dict[str, Any]:
    """Perform non-disruptive GET metadata checks on `/c/<id>/` and `/labs/<id>` plus at most one benign empty `POST {}` when schema is undocumented."""
    clean_base = str(base_url or "http://127.0.0.1:8088").rstrip("/")
    parsed_base = urllib.parse.urlparse(clean_base)
    url = f"{clean_base}/c/{challenge_id}/"
    brief_url = f"{clean_base}/labs/{challenge_id}"
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "STRIX-CTF-Classifier/1.0", "Connection": "close"},
        method="GET",
    )
    meta: dict[str, Any] = {
        "probed": True,
        "url": url,
        "briefing_url": brief_url,
        "http_status": 0,
        "content_type": "",
        "body_len": 0,
        "has_script_or_style": False,
        "script_style_chars": 0,
        "has_form": False,
        "has_non_instance_form": False,
        "has_non_instance_form_fields": False,
        "has_texpbody": False,
        "texpbody_has_example_json": False,
        "declared_post_endpoints": [],
        "has_declared_endpoints": False,
        "has_instructions": False,
        "has_ws_or_graphql": False,
        "briefing_http_status": 0,
        "briefing_has_mission_objective": False,
        "briefing_has_hints": False,
        "briefing_has_tools": False,
        "missing_briefing_fields": [],
        "silent_200_undocumented_schema": False,
        "empty_post_probe": None,
        "error": "",
    }
    body = ""
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            meta["http_status"] = int(resp.status)
            meta["content_type"] = str(resp.headers.get("Content-Type") or "")[:80]
            body = resp.read(32768).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as he:
        meta["http_status"] = int(he.code)
        meta["content_type"] = str((he.headers.get("Content-Type") if he.headers else "") or "")[:80]
        body = he.read(16384).decode("utf-8", errors="ignore") if he.fp else ""
    except Exception as exc:
        meta["error"] = f"{type(exc).__name__}: {str(exc)[:120]}"
        return meta

    meta["body_len"] = len(body)
    noise_blocks = re.findall(r"<(script|style)\b[\s\S]*?</\1>", body, flags=re.I)
    if noise_blocks:
        meta["has_script_or_style"] = True
        meta["script_style_chars"] = sum(
            len(m.group(0)) for m in re.finditer(r"<(script|style)\b[\s\S]*?</\1>", body, flags=re.I)
        )
    has_non_inst_form, has_non_inst_fields, post_eps = _extract_non_instance_forms_and_posts(body)
    has_texp, texp_example = _check_texpbody_example(body)
    meta["has_form"] = bool(re.search(r"<form\b", body, re.I))
    meta["has_non_instance_form"] = has_non_inst_form
    meta["has_non_instance_form_fields"] = has_non_inst_fields
    meta["has_texpbody"] = has_texp
    meta["texpbody_has_example_json"] = texp_example
    meta["declared_post_endpoints"] = post_eps
    meta["has_declared_endpoints"] = bool(_ENDPOINT_DECL_RX.search(body) or post_eps)
    meta["has_instructions"] = bool(_INSTRUCTION_RX.search(body))
    meta["has_ws_or_graphql"] = bool(re.search(r"(websocket|ws://|/ws\b|graphql)", body, re.I))

    # Non-disruptive GET check on /labs/<id> briefing page
    try:
        breq = urllib.request.Request(
            brief_url,
            headers={"User-Agent": "STRIX-CTF-Classifier/1.0", "Connection": "close"},
            method="GET",
        )
        with urllib.request.urlopen(breq, timeout=timeout) as bresp:
            meta["briefing_http_status"] = int(bresp.status)
            bbody = bresp.read(32768).decode("utf-8", errors="ignore")
    except urllib.error.HTTPError as he:
        meta["briefing_http_status"] = int(he.code)
        bbody = he.read(16384).decode("utf-8", errors="ignore") if he.fp else ""
    except Exception:
        bbody = ""

    if bbody:
        has_obj = bool(re.search(r"Mission Objective", bbody, re.I))
        has_hints = bool(re.search(r"Progressive Hints|class\s*=\s*['\"]p-hint['\"]", bbody, re.I))
        has_tools = bool(re.search(r"Recommended Tools", bbody, re.I))
        meta["briefing_has_mission_objective"] = has_obj
        meta["briefing_has_hints"] = has_hints
        meta["briefing_has_tools"] = has_tools
        missing: list[str] = []
        if not has_obj:
            missing.append("mission_objective")
        if not has_hints:
            missing.append("hints")
        if not has_tools:
            missing.append("recommended_tools")
        meta["missing_briefing_fields"] = missing

    # Single benign POST {} check ONLY when JSON POST endpoint is declared with NO form fields and NO example JSON in #tExpBody
    if (
        meta["http_status"] == 200
        and post_eps
        and not has_non_inst_fields
        and not texp_example
    ):
        ep_url = urllib.parse.urljoin(clean_base + "/", post_eps[0])
        parsed_ep = urllib.parse.urlparse(ep_url)
        if parsed_ep.scheme == parsed_base.scheme and parsed_ep.netloc == parsed_base.netloc:
            probe_info: dict[str, Any] = {
                "endpoint": ep_url,
                "http_status": 0,
                "has_validation_hint": False,
                "silent_200_undocumented_schema": False,
                "error": "",
            }
            pbody = ""
            try:
                preq = urllib.request.Request(
                    ep_url,
                    data=b"{}",
                    method="POST",
                    headers={
                        "Content-Type": "application/json",
                        "User-Agent": "STRIX-CTF-Classifier/1.0",
                        "Connection": "close",
                    },
                )
                with urllib.request.urlopen(preq, timeout=timeout) as presp:
                    probe_info["http_status"] = int(presp.status)
                    pbody = presp.read(8192).decode("utf-8", errors="ignore")
            except urllib.error.HTTPError as he:
                probe_info["http_status"] = int(he.code)
                pbody = he.read(4096).decode("utf-8", errors="ignore") if he.fp else ""
            except Exception as exc:
                probe_info["error"] = f"{type(exc).__name__}: {str(exc)[:100]}"

            has_hint = bool(_VALIDATION_HINT_RX.search(pbody))
            probe_info["has_validation_hint"] = has_hint
            if probe_info["http_status"] == 200 and not has_hint and not probe_info["error"]:
                probe_info["silent_200_undocumented_schema"] = True
                meta["silent_200_undocumented_schema"] = True
            meta["empty_post_probe"] = probe_info

    return meta


def _classify_single_row(
    row: Mapping[str, Any],
    base_row: Mapping[str, Any] | None,
    probe: Mapping[str, Any] | None,
    *,
    run_had_live_success: bool,
) -> tuple[str, str, list[str]]:
    """Return `(category_label, primary_reason, secondary_tags)` for one unresolved challenge."""
    cat = str(row.get("category") or "")
    err = str(row.get("error") or "")
    base_err = str((base_row or {}).get("error") or "")
    combined_err = f"{err} {base_err}".strip()
    cand_count = int(row.get("candidate_count") or 0)
    llm_tokens = int(row.get("llm_tokens") or 0)
    llm_turns = int(row.get("llm_turns") or 0)
    llm_fb = bool(row.get("llm_offline_fallback"))
    provs = [str(p).lower() for p in (row.get("llm_providers") or [])]

    secondary: list[str] = []
    if cat in _UNSUPPORTED_WORKFLOW_CATEGORIES:
        secondary.append("complex_protocol_workflow")
    if probe and probe.get("probed") and probe.get("script_style_chars", 0) >= 500:
        secondary.append("high_html_boilerplate")

    # 1. Tool / dependency failures explicitly recorded in error text
    if combined_err and _DEPENDENCY_ERR_RX.search(combined_err):
        return (
            "tool_dependency_problem",
            f"Recorded dependency/tool error: {combined_err[:140]}",
            secondary,
        )

    # 2. Candidate discovered but failed verification
    if cand_count > 0:
        return (
            "verification_failure",
            f"{cand_count} candidate(s) extracted without achieving VERIFIED status.",
            secondary,
        )

    # 3. Live non-disruptive metadata probe reveals broken, undocumented-schema, or missing fixture content
    if probe and probe.get("probed"):
        http_status = int(probe.get("http_status") or 0)
        body_len = int(probe.get("body_len") or 0)
        if http_status == 404 or http_status >= 500 or (http_status == 200 and body_len < 40):
            return (
                "defective_educational_fixture",
                f"Live GET metadata check returned HTTP {http_status} (body_len={body_len}).",
                secondary,
            )
        if probe.get("silent_200_undocumented_schema"):
            secondary.append("silent_200_undocumented_schema")
            return (
                "missing_challenge_information",
                "Declared JSON POST endpoint has no form fields or #tExpBody example JSON, and benign empty POST {} returned silent HTTP 200 with no field-validation hints.",
                secondary,
            )
        if (
            http_status == 200
            and not probe.get("has_form")
            and not probe.get("has_declared_endpoints")
            and not probe.get("has_instructions")
        ):
            return (
                "missing_challenge_information",
                "Live GET landing page exposes no forms, declared endpoints, or task instructions.",
                secondary,
            )

    # 4. Partial live interrupted by quota/rate limit
    if llm_tokens > 0 and llm_fb:
        secondary.append("partial_live_interrupted")
        return (
            "rate_or_quota_limitation",
            f"Executed {llm_turns} turn(s) ({llm_tokens} tokens) on {provs} before offline fallback triggered.",
            secondary,
        )

    # 5. Zero-token offline fallback
    if llm_tokens == 0 and (llm_fb or provs == ["offline"] or _QUOTA_ERR_RX.search(combined_err)):
        if run_had_live_success or _QUOTA_ERR_RX.search(combined_err):
            return (
                "rate_or_quota_limitation",
                "Zero-token offline fallback occurred after live providers reached cooldown/quota in the same run.",
                secondary,
            )
        return (
            "provider_unavailable",
            "No live LLM provider was available or configured during this run (offline fallback).",
            secondary,
        )

    # 6. Full live LLM turns completed without fallback and zero candidates
    if llm_tokens > 0 and not llm_fb:
        if cat in _UNSUPPORTED_WORKFLOW_CATEGORIES:
            return (
                "unsupported_workflow",
                f"Completed {llm_turns} live turn(s) ({llm_tokens} tokens) on multi-step '{cat}' workflow unsupported by headless HTTP loop.",
                secondary,
            )
        secondary.append("pre_fix_response_history_freeze_risk")
        return (
            "incorrect_evidence_interpretation",
            f"Completed {llm_turns} live turn(s) ({llm_tokens} tokens) on {provs} without yielding verified candidates; "
            "prior response_history freeze (24-entry cap) and unstripped HTML boilerplate may have obscured Turn 1 feedback.",
            secondary,
        )

    # 7. Remaining confirmed error / software defect
    if combined_err:
        return (
            "other_confirmed_software_defect",
            f"Unresolved runtime error without LLM fallback: {combined_err[:140]}",
            secondary,
        )
    if cat in _UNSUPPORTED_WORKFLOW_CATEGORIES:
        return (
            "unsupported_workflow",
            f"Category '{cat}' requires workflow automation beyond baseline deterministic HTTP probes.",
            secondary,
        )
    return (
        "other_confirmed_software_defect",
        "No live LLM telemetry or candidate output recorded; requires targeted diagnostic replay.",
        secondary,
    )


def _map_to_section_10(
    sec13_cat: str,
    probe: Mapping[str, Any] | None,
    spec_check: Mapping[str, Any],
) -> str:
    """Map classification + live probe + specialist check into one exact Section-10 category."""
    if sec13_cat == "tool_dependency_problem":
        return "tool_dependency_problems"
    if sec13_cat == "verification_failure":
        return "verification_failure"
    if sec13_cat == "defective_educational_fixture":
        return "defective_challenge_fixtures"
    if probe and probe.get("silent_200_undocumented_schema"):
        return "undocumented_required_inputs"
    if sec13_cat == "missing_challenge_information":
        return "missing_educational_information"
    if sec13_cat in ("rate_or_quota_limitation", "provider_unavailable"):
        return "provider_or_quota_interruption"
    if sec13_cat == "unsupported_workflow":
        return "unsupported_workflow"
    if spec_check.get("mismatch"):
        return "incorrect_specialist_selection"
    if sec13_cat == "incorrect_evidence_interpretation":
        return "incorrect_evidence_interpretation"
    return "other_reproducible_implementation_defect"


def classify_unresolved_challenges(
    baseline_data: Mapping[str, Any],
    llm_data: Mapping[str, Any],
    *,
    probe_live: bool = False,
    base_url: str = "http://127.0.0.1:8088",
    probe_timeout: float = 2.5,
) -> dict[str, Any]:
    """Classify every unresolved challenge in `llm_data` into Section-13 (9) and Section-10 (10) categories."""
    base_by_id = {
        str(r.get("challenge_id") or ""): r
        for r in (baseline_data.get("challenges") or [])
        if isinstance(r, Mapping)
    }
    llm_rows = [r for r in (llm_data.get("challenges") or []) if isinstance(r, Mapping)]
    unresolved_rows = [r for r in llm_rows if str(r.get("status") or "").upper() != "VERIFIED"]

    run_had_live_success = any(
        int(r.get("llm_tokens") or 0) > 0
        and any(str(p).lower() not in ("", "offline") for p in (r.get("llm_providers") or []))
        for r in llm_rows
    )

    counts: dict[str, int] = {cat: 0 for cat in SECTION_13_CATEGORIES}
    sec10_counts: dict[str, int] = {cat: 0 for cat in SECTION_10_CATEGORIES}
    classified_items: list[dict[str, Any]] = []
    lab_design_recs: list[dict[str, Any]] = []
    strix_software_items: list[dict[str, Any]] = []
    probe_ok_count = 0
    probe_err_count = 0
    boilerplate_heavy_count = 0
    silent_200_count = 0

    for row in unresolved_rows:
        cid = str(row.get("challenge_id") or "")
        base_row = base_by_id.get(cid)
        probe = (
            probe_challenge_metadata(cid, base_url=base_url, timeout=probe_timeout)
            if probe_live
            else None
        )
        if probe is not None:
            if probe.get("error"):
                probe_err_count += 1
            else:
                probe_ok_count += 1
            if probe.get("script_style_chars", 0) >= 500:
                boilerplate_heavy_count += 1
            if probe.get("silent_200_undocumented_schema"):
                silent_200_count += 1

        spec_check = _check_specialist_assignment(row)
        sec13_cat, reason, secondary = _classify_single_row(
            row,
            base_row,
            probe,
            run_had_live_success=run_had_live_success,
        )
        if spec_check.get("mismatch") and "incorrect_specialist_selection" not in secondary:
            secondary.append("incorrect_specialist_selection")
        sec10_cat = _map_to_section_10(sec13_cat, probe, spec_check)
        if sec10_cat == "incorrect_specialist_selection" and spec_check.get("reason"):
            reason = f"{spec_check['reason']} ({reason})"

        counts[sec13_cat] += 1
        sec10_counts[sec10_cat] += 1
        item: dict[str, Any] = {
            "challenge_id": cid,
            "category": str(row.get("category") or ""),
            "difficulty": str(row.get("difficulty") or ""),
            "cwe": str(row.get("cwe") or ""),
            "baseline_status": str((base_row or {}).get("status") or ""),
            "llm_assisted_status": str(row.get("status") or ""),
            "llm_turns": int(row.get("llm_turns") or 0),
            "llm_tokens": int(row.get("llm_tokens") or 0),
            "llm_providers": list(row.get("llm_providers") or []),
            "llm_offline_fallback": bool(row.get("llm_offline_fallback")),
            "section_13_category": sec13_cat,
            "section_10_category": sec10_cat,
            "reason": reason,
            "secondary_tags": secondary,
        }
        if spec_check.get("mismatch"):
            item["specialist_assignment"] = spec_check
        if probe is not None:
            item["live_metadata_probe"] = {
                "http_status": probe.get("http_status", 0),
                "body_len": probe.get("body_len", 0),
                "script_style_chars": probe.get("script_style_chars", 0),
                "has_form": probe.get("has_form", False),
                "has_non_instance_form": probe.get("has_non_instance_form", False),
                "has_non_instance_form_fields": probe.get("has_non_instance_form_fields", False),
                "has_texpbody": probe.get("has_texpbody", False),
                "texpbody_has_example_json": probe.get("texpbody_has_example_json", False),
                "declared_post_endpoints": list(probe.get("declared_post_endpoints") or []),
                "has_declared_endpoints": probe.get("has_declared_endpoints", False),
                "has_instructions": probe.get("has_instructions", False),
                "briefing_http_status": probe.get("briefing_http_status", 0),
                "briefing_has_mission_objective": probe.get("briefing_has_mission_objective", False),
                "briefing_has_hints": probe.get("briefing_has_hints", False),
                "briefing_has_tools": probe.get("briefing_has_tools", False),
                "missing_briefing_fields": list(probe.get("missing_briefing_fields") or []),
                "silent_200_undocumented_schema": bool(probe.get("silent_200_undocumented_schema")),
                "empty_post_probe": probe.get("empty_post_probe"),
                "error": probe.get("error", ""),
            }
        classified_items.append(item)

        if sec10_cat == "undocumented_required_inputs":
            lab_design_recs.append(
                {
                    "challenge_id": cid,
                    "section_13_category": sec13_cat,
                    "section_10_category": sec10_cat,
                    "recommendation": (
                        "Return HTTP 422 listing required JSON schema field names on empty {} "
                        "or populate a benign example payload in #tExpBody, keeping vulnerability trigger values undisclosed."
                    ),
                }
            )
        elif sec13_cat in ("defective_educational_fixture", "missing_challenge_information"):
            lab_design_recs.append(
                {
                    "challenge_id": cid,
                    "section_13_category": sec13_cat,
                    "section_10_category": sec10_cat,
                    "recommendation": (
                        "Verify route health and non-empty HTTP response on educational lab gateway."
                        if sec13_cat == "defective_educational_fixture"
                        else "Include explicit protocol/form instructions, Mission Objective, hints, or declared endpoint metadata on /labs/<id> and /c/<id>/."
                    ),
                }
            )
        else:
            strix_software_items.append(
                {
                    "challenge_id": cid,
                    "section_13_category": sec13_cat,
                    "section_10_category": sec10_cat,
                    "category": item["category"],
                }
            )

    by_challenge_category = dict(Counter(item["category"] for item in classified_items).most_common())
    by_difficulty = dict(Counter(item["difficulty"] for item in classified_items).most_common())

    return {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "baseline_total": len(base_by_id),
        "llm_assisted_total": len(llm_rows),
        "llm_assisted_verified": len(llm_rows) - len(unresolved_rows),
        "unresolved_count": len(unresolved_rows),
        "classified_total": sum(counts.values()),
        "classification_complete": sum(counts.values()) == len(unresolved_rows) and sum(sec10_counts.values()) == len(unresolved_rows),
        "quota_interruption_proves_solvability": False,
        "probe_live_enabled": bool(probe_live),
        "probe_summary": {
            "probed": len(unresolved_rows) if probe_live else 0,
            "http_responses": probe_ok_count,
            "connection_errors": probe_err_count,
            "boilerplate_heavy_pages": boilerplate_heavy_count,
            "silent_200_undocumented_schema_count": silent_200_count,
        },
        "section_13_counts": counts,
        "section_10_counts": sec10_counts,
        "unresolved_by_domain_category": by_challenge_category,
        "unresolved_by_difficulty": by_difficulty,
        "strix_ctf_software_scope": {
            "affected_challenge_count": len(strix_software_items),
            "priority_remediations": [
                "Rolling deque(maxlen=40) + dedicated llm_turn_observations so Turn 2/3 always receive Turn 1 feedback.",
                "Strip <script>/<style> boilerplate before prompt construction to cut UI console token overhead.",
                "Add stagnation and duplicate-(status, body_hash) early stop to avoid wasted LLM turns.",
                "Wire generic HTTP 400/422 validation-error JSON adaptation into Step 6 API probes.",
                "Add bounded LRU response cache, adaptive max_tokens budgets, and provider pacing to reduce quota exhaustion.",
                "Expand protocol workflow adapters for WebSocket, OAuth/SAML/OIDC redirects, race conditions, and uploads.",
            ],
            "items": strix_software_items,
        },
        "educational_lab_design_recommendations": {
            "affected_challenge_count": len(lab_design_recs),
            "recommendations": lab_design_recs,
            "note": (
                "No instructor answer keys, flag registries, or solution scripts were read. "
                "Entries appear here only when non-disruptive live metadata probes show missing cues, undocumented schemas, or broken routes."
            ),
        },
        "classifications": classified_items,
    }


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Classify unresolved Web-263 challenges into Section-13 categories.")
    ap.add_argument("--baseline", default=str(ROOT / "logs" / "bench_web263.json"))
    ap.add_argument("--llm-assisted", default=str(ROOT / "logs" / "bench_web263_llm_assisted.json"))
    ap.add_argument("--output", default=str(ROOT / "logs" / "web263_unresolved_classification.json"))
    ap.add_argument("--base-url", default="http://127.0.0.1:8088")
    ap.add_argument("--probe-live", action="store_true", help="Perform non-disruptive GET metadata check on /c/<id>/")
    ap.add_argument("--probe-timeout", type=float, default=2.5)
    args = ap.parse_args(argv)

    baseline_data = json.loads(Path(args.baseline).read_text(encoding="utf-8"))
    llm_data = json.loads(Path(args.llm_assisted).read_text(encoding="utf-8"))
    report = classify_unresolved_challenges(
        baseline_data,
        llm_data,
        probe_live=bool(args.probe_live),
        base_url=str(args.base_url),
        probe_timeout=float(args.probe_timeout),
    )

    serialized = json.dumps(report, indent=2)
    assert_zero_live_secrets(serialized, context="web263_unresolved_classification")
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(serialized + "\n", encoding="utf-8")

    print(
        f"Classified {report['classified_total']}/{report['unresolved_count']} unresolved challenges -> {out_path}"
    )
    print(json.dumps({"section_13_counts": report["section_13_counts"], "section_10_counts": report["section_10_counts"], "quota_interruption_proves_solvability": report["quota_interruption_proves_solvability"]}, indent=2))
    return 0 if report["classification_complete"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
