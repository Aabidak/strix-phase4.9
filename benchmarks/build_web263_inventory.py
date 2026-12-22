#!/usr/bin/env python3
"""
Complete 263-Challenge Structured Inventory Builder
(`benchmarks/build_web263_inventory.py`).

Performs strictly student-facing read-only HTTP GET requests against
`/labs`, `/labs/LAB-NNN`, and `/c/LAB-NNN/` on `--base-url` (bounded concurrency)
and enriches each entry with STRIX CTF's `skills_catalog`, `methodology_engine`,
and `verification_authority` metadata plus optional baseline/prior-classification
status. Output passes `assert_zero_live_secrets()`.
"""
from __future__ import annotations

import argparse
from collections import Counter
import concurrent.futures
import datetime
import html as html_lib
import json
import os
import re
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from strix_paths import get_strix_home  # noqa: E402
from intelligence.report_generator import assert_zero_live_secrets, redact_sensitive_text  # noqa: E402

_STU_TOKEN_RE = re.compile(r"(?i)([?&])(?:strix_stu|strix_anon_student)=[^&#\s\"'<>]+")
_COOKIE_HDR_RE = re.compile(r"(?i)\b(?:Set-Cookie\s*:\s*|strix_anon_student\s*=\s*|strix_stu\s*=\s*)[^\r\n;\"'&<>]+")
_BEARER_RE = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]{8,}")
_CSK_U_RE = re.compile(r"\bcsk_[A-Za-z0-9_-]{8,}")

_LAB_ID_RE = re.compile(r"/labs/(LAB-\d{3,4})\b", re.I)
_FORM_TAG_RE = re.compile(r"<form\b([^>]*)>([\s\S]*?)</form>", re.I)
_INPUT_NAME_RE = re.compile(r"""<(?:input|textarea|select)\b[^>]*\bname\s*=\s*['"]([^'"]+)['"]""", re.I)
_ATTR_ACTION_RE = re.compile(r"""\baction\s*=\s*['"]([^'"]*)['"]""", re.I)
_ATTR_METHOD_RE = re.compile(r"""\bmethod\s*=\s*['"]([^'"]*)['"]""", re.I)
_DECLARED_EP_PAIR_RE = re.compile(
    r"""<code[^>]*>\s*(GET|POST|PUT|PATCH|DELETE)\s*</code>\s*<code[^>]*>\s*(/[^<\s]+)\s*</code>""",
    re.I,
)
_DECLARED_EP_SINGLE_RE = re.compile(
    r"""<code[^>]*>\s*(GET|POST|PUT|PATCH|DELETE)\s+(/c/[^<\s]+|/[^<\s]+)\s*</code>""",
    re.I,
)
_TEXP_BODY_RE = re.compile(r"""<textarea\b[^>]*\bid\s*=\s*['"]tExpBody['"][^>]*>([\s\S]*?)</textarea>""", re.I)
_WS_GQL_RE = re.compile(r"(websocket|ws://|wss://|/ws\b|graphql)", re.I)


def _scrub(text: Any, *, max_len: int = 0) -> str:
    s = redact_sensitive_text(text, redact_flags=True)
    s = _STU_TOKEN_RE.sub(r"\1[REDACTED_SESSION]", s)
    s = _COOKIE_HDR_RE.sub("[REDACTED_SESSION]", s)
    s = _BEARER_RE.sub("[REDACTED_TOKEN]", s)
    s = _CSK_U_RE.sub("[REDACTED_API_KEY]", s)
    if max_len > 0:
        s = s[:max_len]
    return s


def _strip_tags(raw_html: str) -> str:
    cleaned = re.sub(r"<(script|style)\b[\s\S]*?</\1>", " ", raw_html, flags=re.I)
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    return re.sub(r"\s+", " ", html_lib.unescape(cleaned)).strip()


def _http_get(url: str, timeout: float = 8.0) -> tuple[int, str, str]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "STRIX-CTF-Inventory/1.0", "Connection": "close"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return int(resp.status), resp.read().decode("utf-8", errors="replace"), ""
    except urllib.error.HTTPError as he:
        body = he.read().decode("utf-8", errors="replace") if he.fp else ""
        return int(he.code), body, ""
    except Exception as exc:
        return 0, "", _scrub(f"{type(exc).__name__}: {exc}", max_len=160)


def _map_skill_category(raw_cat: str) -> str | None:
    cl = raw_cat.lower()
    if any(k in cl for k in ("ai ", "llm", "prompt", "agent")):
        return "ai_security"
    if any(k in cl for k in ("api", "graphql", "rest", "grpc", "soap")):
        return "api_security"
    if any(k in cl for k in ("crypto", "cipher", "tls", "jwt")):
        return "cryptography"
    return "web_security"


def _map_skills_and_methodology(
    *,
    title: str,
    category: str,
    difficulty: str,
    cwe: str,
    learning_objective: str,
    has_oracle: bool,
) -> tuple[list[dict[str, str]], list[str], dict[str, Any]]:
    clue_text = f"{title} {category} {cwe} {learning_objective}"
    clue_tokens = [tok for tok in re.split(r"[^A-Za-z0-9_-]+", clue_text.lower()) if len(tok) >= 3][:24]

    applicable_skills: list[dict[str, str]] = []
    try:
        from intelligence.skills_catalog import recommend_skills_for_clues

        mapped_cat = _map_skill_category(category)
        recs = recommend_skills_for_clues(clue_tokens, category=mapped_cat, limit=6)
        if not recs:
            recs = recommend_skills_for_clues(clue_tokens, category=None, limit=6)
        for sk in recs:
            if isinstance(sk, Mapping):
                applicable_skills.append(
                    {
                        "skill_id": str(sk.get("skill_id") or ""),
                        "title": _scrub(sk.get("title") or sk.get("name") or "", max_len=120),
                        "category": str(sk.get("category") or ""),
                    }
                )
    except Exception:
        pass

    required_evidence: list[str] = []
    try:
        from intelligence.methodology_engine import select_methodologies

        meths = select_methodologies(
            category="web_exploitation",
            clues=clue_tokens,
            difficulty=difficulty or None,
            limit=3,
        )
        for m in meths:
            if not isinstance(m, Mapping):
                continue
            for item in (m.get("verification_criteria") or m.get("expected_observations") or [])[:3]:
                s = _scrub(str(item), max_len=160)
                if s and s not in required_evidence:
                    required_evidence.append(s)
    except Exception:
        pass

    verification_mechanism: dict[str, Any] = {
        "strategy_id": "",
        "name": "Authorized Student Flag Validator",
        "check_type": "oracle",
        "authoritative": True,
        "endpoint": "/api/student/flags/validate",
        "required_evidence": ["session_scope", "oracle_response"],
    }
    try:
        from intelligence.verification_authority import select_verification_strategy

        strat = select_verification_strategy("web_exploitation", has_oracle=has_oracle)
        if isinstance(strat, Mapping):
            verification_mechanism = {
                "strategy_id": str(strat.get("strategy_id") or ""),
                "name": _scrub(strat.get("name") or "Authorized Student Flag Validator", max_len=120),
                "check_type": str(strat.get("check_type") or "oracle"),
                "authoritative": bool(strat.get("authoritative", True)),
                "endpoint": "/api/student/flags/validate",
                "required_evidence": [str(x) for x in (strat.get("required_evidence") or [])],
            }
            for ev_item in verification_mechanism["required_evidence"]:
                if ev_item not in required_evidence:
                    required_evidence.insert(0, ev_item)
    except Exception:
        if "oracle_response" not in required_evidence:
            required_evidence.append("oracle_response")

    return applicable_skills, required_evidence[:10], verification_mechanism


def _parse_briefing_html(cid: str, raw_html: str) -> dict[str, Any]:
    txt = _strip_tags(raw_html)
    title_m = re.search(rf"{re.escape(cid)}:\s*([^—|–<]+)", txt, re.I)
    cat_m = re.search(rf"Challenge Catalogue\s*/\s*([^/]+?)\s*/\s*{re.escape(cid)}\b", txt, re.I)
    diff_m = re.search(rf"\b{re.escape(cid)}\s+(Beginner|Intermediate|Advanced|Expert|Insane|Titan)\b", txt, re.I)
    cwe_m = re.search(r"\b(CWE-\d+)\b", txt, re.I)
    obj_m = re.search(r"Mission Objective\s*(.*?)\s*(?:How to Practice|Dedicated Target Application|Learning Objectives)", txt, re.I)
    simple_intro = bool(re.search(r"Simple Introduction", txt, re.I))
    has_mission = bool(obj_m and obj_m.group(1).strip())
    has_hints = bool(re.search(r"Progressive Hints", txt, re.I))
    hints_count = len(re.findall(r"class\s*=\s*['\"]p-hint['\"]", raw_html, re.I))
    has_tools = bool(re.search(r"Recommended Tools", txt, re.I))
    tools_sec = re.search(r"Recommended Tools\s*</h4>([\s\S]*?)</div>", raw_html, re.I)
    tools_list: list[str] = []
    if tools_sec:
        for tm in re.findall(r"<span[^>]*>([\s\S]*?)</span>", tools_sec.group(1), re.I):
            tv = _scrub(_strip_tags(tm), max_len=60)
            if tv and tv not in tools_list:
                tools_list.append(tv)

    lo_sec = re.search(r"Learning Objectives\s*</h3>\s*<ul[^>]*>([\s\S]*?)</ul>", raw_html, re.I)
    lo_items: list[str] = []
    if lo_sec:
        for lm in re.findall(r"<li[^>]*>([\s\S]*?)</li>", lo_sec.group(1), re.I):
            lv = _scrub(_strip_tags(lm), max_len=240)
            if lv:
                lo_items.append(lv)

    has_handbook = bool(re.search(r'href\s*=\s*["\']/handbook#', raw_html, re.I))
    has_validator = bool(re.search(r"Original Flag Validator|validateFlag", raw_html, re.I))
    mission_text = _scrub(obj_m.group(1).strip(), max_len=500) if has_mission and obj_m else ""
    learning_objective = mission_text or ("; ".join(lo_items) if lo_items else "")

    missing_fields: list[str] = []
    if not has_mission:
        missing_fields.append("mission_objective")
    if not has_hints or hints_count == 0:
        missing_fields.append("hints")
    if not has_tools or not tools_list:
        missing_fields.append("recommended_tools")
    if not lo_items:
        missing_fields.append("learning_objectives")

    return {
        "title": _scrub(title_m.group(1).strip(), max_len=160) if title_m else cid,
        "category": _scrub(cat_m.group(1).strip(), max_len=100) if cat_m else "Unknown",
        "difficulty": diff_m.group(1).capitalize() if diff_m else "Unknown",
        "cwe": cwe_m.group(1).upper() if cwe_m else "",
        "learning_objective": learning_objective,
        "learning_objective_items": lo_items,
        "has_simple_introduction": simple_intro,
        "has_mission_objective": has_mission,
        "has_hints": has_hints,
        "hints_count": hints_count,
        "has_tools": has_tools,
        "recommended_tools": tools_list,
        "has_handbook_link": has_handbook,
        "has_validator_ui": has_validator,
        "missing_briefing_fields": missing_fields,
    }


def _parse_target_html(raw_html: str) -> dict[str, Any]:
    forms: list[dict[str, Any]] = []
    has_hardened_toggle = False
    for attrs, inner in _FORM_TAG_RE.findall(raw_html):
        act_m = _ATTR_ACTION_RE.search(attrs)
        met_m = _ATTR_METHOD_RE.search(attrs)
        action = _scrub(act_m.group(1).strip(), max_len=160) if act_m else ""
        method = (met_m.group(1).strip().upper() if met_m else "GET")
        if "/_instance/" in action:
            if "mode" in action:
                has_hardened_toggle = True
            continue
        fields = list(dict.fromkeys(_INPUT_NAME_RE.findall(inner)))
        forms.append({"method": method, "action": action, "fields": fields[:20]})

    declared_eps: list[dict[str, str]] = []
    seen_ep: set[tuple[str, str]] = set()
    for rx in (_DECLARED_EP_PAIR_RE, _DECLARED_EP_SINGLE_RE):
        for m_verb, m_path in rx.findall(raw_html):
            verb = m_verb.upper()
            path = _scrub(m_path.strip(), max_len=160)
            if "/_instance/" in path:
                continue
            key = (verb, path)
            if key not in seen_ep:
                seen_ep.add(key)
                declared_eps.append({"method": verb, "path": path})

    texp_m = _TEXP_BODY_RE.search(raw_html)
    texp_present = texp_m is not None
    texp_has_example = False
    if texp_m is not None:
        inner_txt = html_lib.unescape(texp_m.group(1)).strip()
        if inner_txt:
            try:
                parsed = json.loads(inner_txt)
                texp_has_example = bool(isinstance(parsed, dict) and parsed) or bool(isinstance(parsed, list) and parsed)
            except (json.JSONDecodeError, ValueError):
                texp_has_example = bool(re.search(r'"[^"]+"\s*:', inner_txt))

    has_http_console = bool(re.search(r'id\s*=\s*["\']tExpSend["\']', raw_html, re.I))
    has_ws_or_gql = bool(_WS_GQL_RE.search(raw_html))
    if has_ws_or_gql and re.search(r"websocket|wss?://|/ws\b", raw_html, re.I):
        iface_type = "websocket_or_realtime"
    elif any("graphql" in ep["path"].lower() for ep in declared_eps):
        iface_type = "graphql_api"
    elif forms and declared_eps:
        iface_type = "mixed_form_and_api"
    elif forms:
        iface_type = "html_form"
    elif declared_eps or has_http_console:
        iface_type = "json_api"
    else:
        iface_type = "minimal_or_undocumented"

    return {
        "interface_type": iface_type,
        "forms": forms,
        "declared_endpoints": declared_eps,
        "has_hardened_toggle": has_hardened_toggle,
        "has_http_console": has_http_console,
        "texpbody_present": texp_present,
        "texpbody_has_example_json": texp_has_example,
        "has_ws_or_graphql": has_ws_or_gql,
    }


def _collect_single_entry(
    base_url: str,
    cid: str,
    *,
    timeout: float,
    baseline_map: Mapping[str, Mapping[str, Any]],
    prior_cls_map: Mapping[str, Mapping[str, Any]],
) -> dict[str, Any]:
    root = base_url.rstrip("/")
    brief_url = f"{root}/labs/{cid}"
    target_url = f"{root}/c/{cid}/"
    b_status, b_html, b_err = _http_get(brief_url, timeout=timeout)
    t_status, t_html, t_err = _http_get(target_url, timeout=timeout)

    brief = _parse_briefing_html(cid, b_html) if b_html else {
        "title": cid,
        "category": "Unknown",
        "difficulty": "Unknown",
        "cwe": "",
        "learning_objective": "",
        "learning_objective_items": [],
        "has_simple_introduction": False,
        "has_mission_objective": False,
        "has_hints": False,
        "hints_count": 0,
        "has_tools": False,
        "recommended_tools": [],
        "has_handbook_link": False,
        "has_validator_ui": False,
        "missing_briefing_fields": ["mission_objective", "hints", "recommended_tools", "learning_objectives"],
    }
    tgt = _parse_target_html(t_html) if t_html else {
        "interface_type": "minimal_or_undocumented",
        "forms": [],
        "declared_endpoints": [],
        "has_hardened_toggle": False,
        "has_http_console": False,
        "texpbody_present": False,
        "texpbody_has_example_json": False,
        "has_ws_or_graphql": False,
    }

    brow = baseline_map.get(cid.upper())
    prow = prior_cls_map.get(cid.upper())

    if brief["category"] == "Unknown" and brow and brow.get("category"):
        brief["category"] = str(brow["category"])
    if brief["difficulty"] == "Unknown" and brow and brow.get("difficulty"):
        brief["difficulty"] = str(brow["difficulty"])
    if not brief["cwe"] and brow and brow.get("cwe"):
        brief["cwe"] = str(brow["cwe"])

    artifacts: list[str] = []
    if b_status == 200:
        artifacts.append("briefing_page")
    if brief["has_simple_introduction"]:
        artifacts.append("simple_introduction")
    if brief["has_mission_objective"]:
        artifacts.append("mission_objective")
    if brief["hints_count"] > 0:
        artifacts.append(f"progressive_hints:{brief['hints_count']}")
    if brief["recommended_tools"]:
        artifacts.append("recommended_tools")
    if brief["has_handbook_link"]:
        artifacts.append("handbook_guide_link")
    if tgt["forms"]:
        artifacts.append(f"html_forms:{len(tgt['forms'])}")
    if tgt["declared_endpoints"]:
        artifacts.append(f"declared_endpoints:{len(tgt['declared_endpoints'])}")
    if tgt["has_http_console"]:
        artifacts.append("http_console")
    if tgt["texpbody_has_example_json"]:
        artifacts.append("texpbody_example_json")
    if tgt["has_hardened_toggle"]:
        artifacts.append("hardened_mode_toggle")

    applicable_skills, required_evidence, verification_mechanism = _map_skills_and_methodology(
        title=brief["title"],
        category=brief["category"],
        difficulty=brief["difficulty"],
        cwe=brief["cwe"],
        learning_objective=brief["learning_objective"],
        has_oracle=bool(brief["has_validator_ui"] or True),
    )

    existing_status = str(brow.get("status") or "NOT_TESTED").upper() if brow else "NOT_TESTED"
    prev_cls: dict[str, Any] = {}
    if prow:
        prev_cls = {
            "section_13_category": str(prow.get("section_13_category") or ""),
            "section_10_category": str(prow.get("section_10_category") or ""),
            "reason": _scrub(prow.get("reason") or "", max_len=240),
        }

    return {
        "challenge_id": cid.upper(),
        "title": brief["title"],
        "category": brief["category"],
        "difficulty": brief["difficulty"],
        "cwe": brief["cwe"],
        "learning_objective": brief["learning_objective"],
        "available_artifacts": artifacts,
        "documented_challenge_interface": {
            "briefing_url": brief_url,
            "target_url": target_url,
            "http_status_briefing": b_status,
            "http_status_target": t_status,
            "interface_type": tgt["interface_type"],
            "forms": tgt["forms"],
            "declared_endpoints": tgt["declared_endpoints"],
            "has_http_console": tgt["has_http_console"],
            "texpbody_present": tgt["texpbody_present"],
            "texpbody_has_example_json": tgt["texpbody_has_example_json"],
            "recommended_tools": brief["recommended_tools"],
            "missing_briefing_fields": brief["missing_briefing_fields"],
            "errors": [e for e in (b_err, t_err) if e],
        },
        "applicable_skills": applicable_skills,
        "required_evidence": required_evidence,
        "verification_mechanism": verification_mechanism,
        "existing_implementation_status": existing_status,
        "previous_failure_classification": prev_cls,
    }


def _discover_lab_ids(base_url: str, timeout: float = 8.0) -> tuple[list[str], str]:
    status, body, err = _http_get(f"{base_url.rstrip('/')}/labs", timeout=timeout)
    if err:
        return [], err
    if status != 200:
        return [], f"HTTP {status} from /labs"
    ids = list(dict.fromkeys(x.upper() for x in _LAB_ID_RE.findall(body)))
    return ids, ""


def _load_json_dict(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def build_inventory(
    *,
    base_url: str = "http://127.0.0.1:8088",
    workers: int = 10,
    timeout: float = 8.0,
    baseline_json: Path | None = None,
    prior_classification_json: Path | None = None,
    limit: int = 0,
    out_path: Path | None = None,
) -> dict[str, Any]:
    lab_ids, disc_err = _discover_lab_ids(base_url, timeout=timeout)
    if limit > 0:
        lab_ids = lab_ids[:limit]

    base_data = _load_json_dict(baseline_json)
    prior_data = _load_json_dict(prior_classification_json)
    baseline_map = {
        str(r.get("challenge_id") or "").upper(): r
        for r in (base_data.get("challenges") or [])
        if isinstance(r, Mapping) and r.get("challenge_id")
    }
    prior_cls_map = {
        str(r.get("challenge_id") or "").upper(): r
        for r in (prior_data.get("classifications") or [])
        if isinstance(r, Mapping) and r.get("challenge_id")
    }

    eff_workers = max(1, min(20, int(workers)))
    challenges: list[dict[str, Any]] = []
    if lab_ids:
        with concurrent.futures.ThreadPoolExecutor(max_workers=eff_workers) as pool:
            futs = [
                pool.submit(
                    _collect_single_entry,
                    base_url,
                    cid,
                    timeout=timeout,
                    baseline_map=baseline_map,
                    prior_cls_map=prior_cls_map,
                )
                for cid in lab_ids
            ]
            for fut in concurrent.futures.as_completed(futs):
                challenges.append(fut.result())

    challenges.sort(
        key=lambda r: (
            0 if re.match(r"^LAB-\d+$", r["challenge_id"]) else 1,
            int(r["challenge_id"].split("-")[1]) if re.match(r"^LAB-\d+$", r["challenge_id"]) else 0,
            r["challenge_id"],
        )
    )

    by_category = dict(Counter(c["category"] for c in challenges).most_common())
    by_difficulty = dict(Counter(c["difficulty"] for c in challenges).most_common())
    interface_types = dict(
        Counter(c["documented_challenge_interface"]["interface_type"] for c in challenges).most_common()
    )
    missing_briefing_fields_count = sum(
        1 for c in challenges if c["documented_challenge_interface"]["missing_briefing_fields"]
    )
    by_existing_status = dict(Counter(c["existing_implementation_status"] for c in challenges).most_common())

    report = {
        "inventory_type": "strix_ctf_web263_challenge_inventory",
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "base_url": _scrub(base_url, max_len=160),
        "discovery_error": disc_err,
        "summary": {
            "total_challenges": len(challenges),
            "by_category": by_category,
            "by_difficulty": by_difficulty,
            "interface_types": interface_types,
            "missing_briefing_fields_count": missing_briefing_fields_count,
            "by_existing_status": by_existing_status,
        },
        "challenges": challenges,
    }

    serialized = json.dumps(report, indent=2) + "\n"
    assert_zero_live_secrets(serialized, context="web263_challenge_inventory")

    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".inv_", suffix=".tmp", dir=str(out_path.parent))
        tmp_path = Path(tmp_name)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(serialized)
            os.replace(tmp_path, out_path)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

    return report


def main(argv: Sequence[str] | None = None) -> int:
    home = get_strix_home()
    ap = argparse.ArgumentParser(description="Build structured student-facing inventory for the Web-263 lab catalog.")
    ap.add_argument("--base-url", default="http://127.0.0.1:8088")
    ap.add_argument("--workers", type=int, default=10)
    ap.add_argument("--timeout", type=float, default=8.0)
    ap.add_argument("--baseline-json", default="", help="Optional baseline benchmark JSON for existing_implementation_status.")
    ap.add_argument("--prior-classification-json", default="", help="Optional prior unresolved classification JSON.")
    ap.add_argument("--limit", type=int, default=0, help="Optional cap on discovered challenges (0 = all).")
    ap.add_argument("--out", default=str(home / "logs" / "web263_challenge_inventory.json"))
    args = ap.parse_args(argv)

    rep = build_inventory(
        base_url=args.base_url,
        workers=args.workers,
        timeout=args.timeout,
        baseline_json=Path(args.baseline_json).expanduser().resolve() if args.baseline_json else None,
        prior_classification_json=Path(args.prior_classification_json).expanduser().resolve() if args.prior_classification_json else None,
        limit=args.limit,
        out_path=Path(args.out).expanduser().resolve(),
    )
    print(json.dumps({"out": args.out, "summary": rep["summary"], "discovery_error": rep["discovery_error"]}, indent=2))
    return 0 if not rep["discovery_error"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
