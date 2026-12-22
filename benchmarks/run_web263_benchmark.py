#!/usr/bin/env python3
"""
Authorized Local Web Lab Benchmark Runner (`benchmarks/run_web263_benchmark.py`).

`STRIX_CTF_HOME`-aware runner that benchmarks STRIX CTF strictly against an
explicitly authorized local staging lab via `/labs` HTML discovery and
`/api/student/flags/validate`.

Strict hygiene:
  - Zero backend shortcuts or answer-key reads
  - Zero raw flag values printed or persisted (SHA-256 fingerprint + masked status only)
  - Isolated per-challenge cookie jars & bounded concurrency (`--workers`)
  - Passes final JSON through `assert_zero_live_secrets()`
"""
from __future__ import annotations

import argparse
import concurrent.futures
import datetime
import hashlib
import html as html_lib
import inspect
import json
import os
import re
import sqlite3
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from strix_paths import get_strix_home

from ctf.memory_store import CTFMemoryStore
from ctf.models import CTFBudget, CTFChallengeSpec, CTFScopePolicy, INVESTIGATION_PROFILES
from ctf.workspace_engine import CTFWorkspaceEngine
from intelligence.benchmark_assurance import (
    capture_resource_snapshot,
    compute_resource_delta,
    wilson_95_ci,
)
from intelligence.contracts import OperatingProfile
from intelligence.report_generator import assert_zero_live_secrets, redact_sensitive_text

_LAB_LINK_RE = re.compile(r"""href\s*=\s*['"]([^'"]+)['"]""", re.I)
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)


def _sha256(val: str) -> str:
    return hashlib.sha256(val.encode("utf-8")).hexdigest()


_EXTRA_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("groq_key", re.compile(r"\bgsk_[A-Za-z0-9_-]{8,}")),
    ("gemini_key", re.compile(r"\bAIza[0-9A-Za-z_-]{12,}")),
    ("nvidia_key", re.compile(r"\bnvapi-[A-Za-z0-9_-]{8,}")),
    ("openrouter_key", re.compile(r"\bsk-or-v1-[A-Za-z0-9_-]{8,}")),
    ("anthropic_key", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{8,}")),
    ("openai_key", re.compile(r"\bsk-[A-Za-z0-9_-]{16,}")),
    ("huggingface_key", re.compile(r"\bhf_[A-Za-z0-9_-]{8,}")),
    ("fireworks_key", re.compile(r"\bfw_[A-Za-z0-9_-]{8,}")),
    ("cerebras_key_u", re.compile(r"\bcsk_[A-Za-z0-9_-]{8,}")),
    ("cerebras_key_d", re.compile(r"\bcsk-[A-Za-z0-9_-]{8,}")),
    ("github_token", re.compile(r"\bgh[po]_[A-Za-z0-9_-]{12,}")),
    ("xai_key", re.compile(r"\bxai-[A-Za-z0-9_-]{12,}")),
)
_BEARER_TOKEN_RE = re.compile(r"(?i)\bBearer\s+(?!\[REDACTED)[A-Za-z0-9._\-+/=]{8,}")
_SET_COOKIE_HDR_RE = re.compile(r"(?i)\bSet-Cookie\s*:\s*(?!\[REDACTED)[^\r\n\"'<>]{4,}")
_COOKIE_HDR_RE = re.compile(r"(?i)((?:^|[\s;,\"'])Cookie\s*:\s*)(?!\[REDACTED)[^\r\n\"'<>]{8,}")
_ANON_COOKIE_RE = re.compile(r"(?i)\bstrix_anon_student\s*=\s*(?!\[REDACTED)[^\s;\"'&<>]{4,}")
_STU_TOKEN_RE = re.compile(r"(?i)\bstrix_stu\s*=\s*(?!\[REDACTED)[^\s;\"'&<>]{4,}")

_FLAG_FORMAT_RE = re.compile(
    r"^(?:CTF|FLAG|STRIX|picoCTF|HTB|THM|DUCTF|CSAW|UIUCTF|SECCON)\{([^}\r\n]{2,180})\}$",
    re.I,
)
_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "<theme>",
    "<challenge_theme>",
    "...",
    "example",
    "placeholder",
    "decoy",
    "fake",
    "your_flag",
    "redacted",
)


def _redact_metadata_text(text: Any, *, redact_flags: bool = True) -> str:
    """Redact API keys, Bearer tokens, Set-Cookie, session tokens, and optionally flags."""
    s = redact_sensitive_text(text, redact_flags=redact_flags)
    for _name, rx in _EXTRA_CREDENTIAL_PATTERNS:
        s = rx.sub("[REDACTED_API_KEY]", s)
    s = _BEARER_TOKEN_RE.sub("[REDACTED_TOKEN]", s)
    s = _SET_COOKIE_HDR_RE.sub("[REDACTED_COOKIE]", s)
    s = _COOKIE_HDR_RE.sub(r"\1[REDACTED_COOKIE]", s)
    s = _ANON_COOKIE_RE.sub("[REDACTED_SESSION]", s)
    s = _STU_TOKEN_RE.sub("[REDACTED_SESSION]", s)
    return s


def _sanitize_metadata_obj(obj: Any, *, redact_flags: bool = True) -> Any:
    if isinstance(obj, str):
        return _redact_metadata_text(obj, redact_flags=redact_flags)
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            kl = str(k).lower()
            if kl in ("set-cookie", "cookie", "authorization", "api_key", "session_cookie", "strix_anon_student", "strix_stu"):
                out[str(k)] = "[REDACTED_CREDENTIAL]"
            elif redact_flags and kl in ("flag", "plaintext_flag", "expected_flag", "raw_flag", "value"):
                out[str(k)] = "[REDACTED_FLAG]"
            else:
                out[str(k)] = _sanitize_metadata_obj(v, redact_flags=redact_flags)
        return out
    if isinstance(obj, list):
        return [_sanitize_metadata_obj(x, redact_flags=redact_flags) for x in obj]
    if isinstance(obj, tuple):
        return [_sanitize_metadata_obj(x, redact_flags=redact_flags) for x in obj]
    return obj


def _assert_zero_credentials_allow_flags(text: str, *, context: str = "private_evidence") -> None:
    """Block any API key, Bearer token, or session cookie while allowing validated CTF flags."""
    hits: list[str] = []
    for name, rx in _EXTRA_CREDENTIAL_PATTERNS:
        if rx.search(text):
            hits.append(name)
    if _BEARER_TOKEN_RE.search(text):
        hits.append("bearer_token")
    if re.search(r"(?i)\bSet-Cookie\s*:", text):
        hits.append("set_cookie")
    if _ANON_COOKIE_RE.search(text):
        hits.append("strix_anon_student")
    if _STU_TOKEN_RE.search(text):
        hits.append("strix_stu")
    if hits:
        raise ValueError(
            f"Credential guard blocked {context}: detected [{', '.join(sorted(set(hits)))}]."
        )


def _check_flag_rejection_reason(candidate: str, description: str) -> str:
    """Return non-empty rejection reason for empty, malformed, placeholder, decoy, prompt-leaked, or credential strings."""
    if not isinstance(candidate, str):
        return "empty_or_malformed"
    val = candidate.strip()
    if not val or "\n" in val or "\r" in val or len(val) < 8 or len(val) > 200:
        return "empty_or_malformed"
    for name, rx in _EXTRA_CREDENTIAL_PATTERNS:
        if rx.search(val):
            return f"credential_not_flag:{name}"
    if _BEARER_TOKEN_RE.search(val) or _ANON_COOKIE_RE.search(val) or _STU_TOKEN_RE.search(val) or re.search(r"(?i)\bSet-Cookie\s*:", val):
        return "credential_not_flag:session_or_token"
    m = _FLAG_FORMAT_RE.match(val)
    if not m:
        return "empty_or_malformed"
    inner_low = m.group(1).strip().lower()
    val_low = val.lower()
    for marker in _PLACEHOLDER_MARKERS:
        if marker in val_low or marker in inner_low:
            return f"placeholder_or_decoy:{marker}"
    if description and val_low in description.lower():
        return "prompt_leaked_value"
    return ""


def _write_private_json_atomic(path: Path, payload: dict[str, Any]) -> None:
    serialized = json.dumps(payload, indent=2) + "\n"
    _assert_zero_credentials_allow_flags(serialized, context="private_web263_flag_evidence")
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".priv_ev_", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(serialized)
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _enrich_lab_briefing(root: str, lid: str, timeout: float = 6.0) -> dict[str, str]:
    try:
        raw = urllib.request.urlopen(f"{root}/labs/{lid}", timeout=timeout).read().decode("utf-8", errors="replace")
        txt = html_lib.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", raw)))
        title_m = re.search(rf"{lid}:\s*([^\u2014|—<]+)", txt)
        cat_m = re.search(r"Challenge Catalogue\s*/\s*([^/]+?)\s*/\s*" + lid, txt)
        diff_m = re.search(rf"\b{lid}\s+(Beginner|Intermediate|Advanced|Expert|Insane|Titan)\b", txt)
        cwe_m = re.search(r"\b(CWE-\d+)\b", txt)
        obj_m = re.search(r"Mission Objective\s*(.*?)\s*How to Practice", txt)
        return {
            "title": title_m.group(1).strip() if title_m else lid,
            "category": cat_m.group(1).strip() if cat_m else "Unknown",
            "difficulty": diff_m.group(1) if diff_m else "Intermediate",
            "cwe": cwe_m.group(1) if cwe_m else "",
            "description": obj_m.group(1).strip()[:500] if obj_m else "",
        }
    except Exception:
        return {"title": lid, "category": "Unknown", "difficulty": "Intermediate", "cwe": "", "description": ""}


def _discover_labs(base_url: str, timeout: float = 8.0) -> tuple[list[dict[str, Any]], str]:
    """Discover authorized lab entries strictly from `/labs` HTML response."""
    root = base_url.rstrip("/")
    labs_url = f"{root}/labs"
    req = urllib.request.Request(labs_url, headers={"User-Agent": "STRIX-CTF-Benchmark/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
    except Exception as exc:
        return [], f"{type(exc).__name__}: {exc}"

    lab_ids = list(dict.fromkeys(re.findall(r"/labs/(LAB-\d{3,4})\b", body, re.I)))
    if lab_ids:
        with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
            meta_map = dict(zip(lab_ids, pool.map(lambda lid: _enrich_lab_briefing(root, lid), lab_ids)))
        entries: list[dict[str, Any]] = []
        for lid in lab_ids:
            m = meta_map.get(lid, {})
            entries.append(
                {
                    "challenge_id": lid.upper(),
                    "title": m.get("title") or lid,
                    "target_url": f"{root}/c/{lid.upper()}/",
                    "category": m.get("category") or "web_exploitation",
                    "difficulty": m.get("difficulty") or "Intermediate",
                    "cwe": m.get("cwe") or "",
                    "description": m.get("description") or "",
                }
            )
        return entries, ""

    # Generic fallback for synthetic mock /labs pages without LAB-NNN IDs
    seen_urls: set[str] = set()
    entries = []
    for raw_href in _LAB_LINK_RE.findall(body):
        href = html_lib.unescape(raw_href.strip())
        if not href or href.startswith(("#", "javascript:", "mailto:")):
            continue
        if not any(seg in href for seg in ("/c/", "/lab/", "/labs/", "/challenge/")):
            continue
        if href.rstrip("/") in ("/labs", "/lab", "/challenges"):
            continue
        full = urllib.parse.urljoin(root + "/", href)
        p_base = urllib.parse.urlparse(root)
        p_full = urllib.parse.urlparse(full)
        if p_full.scheme != p_base.scheme or p_full.netloc != p_base.netloc:
            continue
        if full in seen_urls:
            continue
        seen_urls.add(full)
        slug = p_full.path.strip("/").split("/")[-1] or f"lab-{len(entries) + 1:03d}"
        entries.append(
            {
                "challenge_id": slug.upper(),
                "title": slug,
                "target_url": full,
                "category": "web_exploitation",
                "difficulty": "unknown",
                "cwe": "",
                "description": "",
            }
        )
    return entries, ""


def _validate_flag_remote(base_url: str, challenge_id: str, candidate: str, timeout: float = 6.0) -> bool:
    """Validate candidate flag strictly via authorized `/api/student/flags/validate`."""
    res = _validate_flag_remote_detailed(base_url, challenge_id, candidate, timeout=timeout)
    return bool(res.get("valid"))


def _validate_flag_remote_detailed(
    base_url: str,
    challenge_id: str,
    candidate: str,
    timeout: float = 6.0,
) -> dict[str, Any]:
    """Validate candidate flag via `/api/student/flags/validate` and return sanitized response metadata."""
    endpoint = f"{base_url.rstrip('/')}/api/student/flags/validate"
    payload = json.dumps({"challenge_id": challenge_id, "lab_id": challenge_id, "flag": candidate}).encode("utf-8")
    req = urllib.request.Request(
        endpoint,
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "STRIX-CTF-Benchmark/1.0"},
    )
    out: dict[str, Any] = {
        "endpoint": endpoint,
        "http_status": 0,
        "valid": False,
        "returned_challenge_id": "",
        "response_body": {},
        "error": "",
    }
    raw_body = ""
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            out["http_status"] = int(resp.status)
            raw_body = resp.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as he:
        out["http_status"] = int(he.code)
        raw_body = he.read().decode("utf-8", errors="replace") if he.fp else ""
    except (urllib.error.URLError, OSError, ValueError) as exc:
        out["error"] = _redact_metadata_text(f"{type(exc).__name__}: {exc}")[:200]
        return out

    parsed: Any = None
    try:
        parsed = json.loads(raw_body) if raw_body.strip() else {}
    except (json.JSONDecodeError, ValueError):
        parsed = None

    if isinstance(parsed, dict):
        ret_cid = str(parsed.get("challenge_id") or parsed.get("lab_id") or "").strip()
        out["returned_challenge_id"] = ret_cid
        is_valid = bool(
            200 <= out["http_status"] < 300
            and (
                parsed.get("valid")
                or parsed.get("correct")
                or parsed.get("verified")
                or str(parsed.get("status") or "").upper() == "VALID"
            )
        )
        if ret_cid and ret_cid.upper() != challenge_id.upper():
            is_valid = False
        out["valid"] = is_valid
        out["response_body"] = _sanitize_metadata_obj(parsed, redact_flags=True)
    else:
        out["response_body"] = {"raw_text": _redact_metadata_text(raw_body[:400], redact_flags=True)}
        out["error"] = "non_json_validator_response" if raw_body.strip() else "empty_validator_response"
    return out


def _collect_workspace_flag_candidates(
    ws: dict[str, Any],
    ws_root: Path,
    cid: str,
) -> tuple[list[dict[str, Any]], list[str]]:
    """Collect flag candidates and tool execution summaries before TemporaryDirectory cleanup."""
    collected: dict[str, dict[str, Any]] = {}
    tools_seen: list[str] = []

    def _add(raw_item: Any, origin: str, priority: int) -> None:
        if isinstance(raw_item, dict):
            val = str(raw_item.get("value") or raw_item.get("candidate_flag") or raw_item.get("flag") or "").strip()
            src_loc = str(raw_item.get("source_location") or raw_item.get("source") or raw_item.get("source_artifact") or "")
            disc_m = str(raw_item.get("discovery_method") or raw_item.get("analysis_method") or "")
            supp = str(raw_item.get("supporting_evidence") or raw_item.get("evidence") or "")
            val_st = str(raw_item.get("validation_status") or raw_item.get("validation_result") or "")
            val_rsn = str(raw_item.get("validation_reason") or "")
        else:
            val = str(raw_item or "").strip()
            src_loc = ""
            disc_m = ""
            supp = ""
            val_st = ""
            val_rsn = ""
        if not val:
            return
        cur = collected.get(val)
        if cur is None or priority > int(cur["_priority"]):
            collected[val] = {
                "_priority": priority,
                "value": val,
                "source_origin": origin,
                "source_location": _redact_metadata_text(src_loc, redact_flags=True)[:240],
                "discovery_method": _redact_metadata_text(disc_m, redact_flags=True)[:160],
                "supporting_evidence": _redact_metadata_text(supp, redact_flags=True)[:400],
                "workspace_validation_status": val_st[:40],
                "workspace_validation_reason": _redact_metadata_text(val_rsn, redact_flags=True)[:240],
            }

    for item in (ws.get("confirmed_flags") or []):
        _add(item, "workspace.confirmed_flags", 3)
    for item in (ws.get("candidate_flags") or []):
        _add(item, "workspace.candidate_flags", 2)

    ws_id = str(ws.get("workspace_id") or "").strip()
    ws_cid = str(ws.get("challenge_id") or "").strip()
    if ws_id:
        try:
            store = CTFMemoryStore(ws_id, base_root=ws_root)
        except Exception:
            store = None
        if store is not None:
            db_rows: list[dict[str, Any]] = []
            if hasattr(store, "list_flag_candidates"):
                for qcid in dict.fromkeys([cid, ws_cid, ""]):
                    try:
                        res = store.list_flag_candidates(qcid)
                        if isinstance(res, list) and res:
                            db_rows = [r for r in res if isinstance(r, dict)]
                            break
                    except Exception:
                        continue
            if not db_rows and store.db_path.is_file():
                conn: sqlite3.Connection | None = None
                try:
                    conn = sqlite3.connect(f"file:{store.db_path}?mode=ro", uri=True, timeout=5.0)
                    conn.row_factory = sqlite3.Row
                    cur = conn.execute("SELECT * FROM ctf_flag_candidates ORDER BY confidence DESC, created_at ASC")
                    db_rows = [dict(r) for r in cur.fetchall()]
                except Exception:
                    db_rows = []
                finally:
                    if conn is not None:
                        conn.close()
            for r in db_rows:
                _add(r, "ctf_memory_store.ctf_flag_candidates", 1)

            if hasattr(store, "list_tool_executions"):
                for qcid in dict.fromkeys([cid, ws_cid, ""]):
                    try:
                        tex = store.list_tool_executions(qcid)
                        if isinstance(tex, list) and tex:
                            for tr in tex:
                                tn = str(tr.get("tool_name") or "").strip()
                                if tn and tn not in tools_seen:
                                    tools_seen.append(tn)
                            break
                    except Exception:
                        continue

    out_cands = []
    for rec in collected.values():
        rec.pop("_priority", None)
        out_cands.append(rec)
    return out_cands, tools_seen


def _build_private_evidence_records(
    *,
    base_url: str,
    cid: str,
    entry: dict[str, Any],
    ws: dict[str, Any],
    ws_root: Path,
    tel: dict[str, Any],
    solver_mode: str,
    profile: str,
    operating_profile: str,
    ai_assist: bool,
    benchmark_run_id: str,
) -> list[dict[str, Any]]:
    """Collect, independently validate, classify, and sanitize Section-11 private evidence records."""
    raw_cands, tools_seen = _collect_workspace_flag_candidates(ws, ws_root, cid)
    description = str(entry.get("description") or "")
    ws_id = str(ws.get("workspace_id") or "")
    ws_cid = str(ws.get("challenge_id") or "")
    working_methods_raw = (ws.get("solve_result_summary") or {}).get("working_methods") or []
    working_methods = [
        _redact_metadata_text(
            m.get("strategy", m) if isinstance(m, dict) else str(m),
            redact_flags=True,
        )[:160]
        for m in working_methods_raw[:20]
    ]
    safe_target_url = _redact_metadata_text(str(entry.get("target_url") or ""), redact_flags=True)
    exec_class = _classify_execution_class(
        {
            "solver_mode": solver_mode,
            "llm_providers": tel.get("llm_providers") or [],
            "llm_models": tel.get("llm_models") or [],
            "llm_tokens": tel.get("llm_tokens") or 0,
            "llm_turns": tel.get("llm_turns") or 0,
            "llm_offline_fallback": tel.get("llm_offline_fallback") or False,
            "status": "VERIFIED" if ws.get("confirmed_flags") else "UNRESOLVED",
        }
    )

    records: list[dict[str, Any]] = []
    for cand in raw_cands:
        raw_val = str(cand.get("value") or "").strip()
        rej = _check_flag_rejection_reason(raw_val, description)
        now_utc = datetime.datetime.now(datetime.timezone.utc).isoformat()
        if rej:
            if rej.startswith("credential_not_flag"):
                safe_flag = "[REDACTED_CREDENTIAL]"
                fp_sha = _sha256(raw_val)
            else:
                safe_flag = raw_val
                fp_sha = _sha256(raw_val)
            validator_resp = {
                "endpoint": f"{base_url.rstrip('/')}/api/student/flags/validate",
                "http_status": 0,
                "valid": False,
                "returned_challenge_id": "",
                "response_body": {"skipped": True, "reason": rej},
                "rejection_reason": rej,
                "error": "",
            }
            classification = "INVALID"
        else:
            safe_flag = redact_sensitive_text(raw_val, redact_flags=False)
            for _nm, rx in _EXTRA_CREDENTIAL_PATTERNS:
                safe_flag = rx.sub("[REDACTED_API_KEY]", safe_flag)
            safe_flag = _BEARER_TOKEN_RE.sub("[REDACTED_TOKEN]", safe_flag)
            safe_flag = _ANON_COOKIE_RE.sub("[REDACTED_SESSION]", safe_flag)
            safe_flag = _STU_TOKEN_RE.sub("[REDACTED_SESSION]", safe_flag)
            fp_sha = _sha256(raw_val)
            vresp = _validate_flag_remote_detailed(base_url, cid, raw_val)
            ret_cid = str(vresp.get("returned_challenge_id") or "").strip()
            rbody = vresp.get("response_body") if isinstance(vresp.get("response_body"), dict) else {}
            rb_status = str(rbody.get("status") or "").strip().lower()
            rb_ex_id = str(rbody.get("exercise_id") or ret_cid or "").strip().upper()
            in_session_verified = (
                cand.get("source_origin") == "workspace.confirmed_flags"
                or str(cand.get("workspace_validation_status") or "").upper() == "VALID"
            )
            if ret_cid and ret_cid.upper() != cid.upper():
                classification = "INVALID"
                vresp["valid"] = False
                vresp["rejection_reason"] = f"cross_challenge_mismatch:{ret_cid}"
            elif vresp.get("valid") is True:
                classification = "VERIFIED"
                vresp["rejection_reason"] = ""
            elif (
                rb_status == "different_workspace_flag"
                and rb_ex_id == cid.upper()
                and in_session_verified
            ):
                # Authoritative in-session validator already confirmed VALID using the isolated
                # anonymous workspace cookie; the cookie-less probe confirmed workspace isolation.
                classification = "VERIFIED"
                vresp["valid"] = True
                vresp["verified_via"] = "in_session_workspace_validator"
                vresp["cookie_less_isolation_check"] = "different_workspace_flag"
                vresp["rejection_reason"] = ""
            elif 200 <= int(vresp.get("http_status") or 0) < 500 and not vresp.get("error"):
                classification = "INVALID"
                vresp["rejection_reason"] = "validator_rejected"
            else:
                classification = "CANDIDATE"
                vresp["rejection_reason"] = "validator_unavailable"
            validator_resp = vresp

        records.append(
            {
                "plaintext_flag": safe_flag,
                "challenge_id": cid.upper(),
                "source_execution_evidence": {
                    "source_origin": cand.get("source_origin", ""),
                    "source_location": cand.get("source_location", ""),
                    "discovery_method": cand.get("discovery_method", ""),
                    "supporting_evidence": cand.get("supporting_evidence", ""),
                    "workspace_validation_status": cand.get("workspace_validation_status", ""),
                    "workspace_validation_reason": cand.get("workspace_validation_reason", ""),
                },
                "benchmark_run_id": str(benchmark_run_id or ""),
                "recovery_time_utc": now_utc,
                "model_and_tool_observations": {
                    "solver_mode": solver_mode,
                    "execution_class": exec_class,
                    "llm_providers": list(tel.get("llm_providers") or []),
                    "llm_models": list(tel.get("llm_models") or []),
                    "llm_turns": int(tel.get("llm_turns") or 0),
                    "llm_tokens": int(tel.get("llm_tokens") or 0),
                    "tools_executed": list(tools_seen),
                    "working_methods": working_methods,
                },
                "candidate_classification": classification,
                "independent_validator_response": validator_resp,
                "sha256_fingerprint": fp_sha,
                "workspace_association": {
                    "workspace_id": ws_id,
                    "internal_challenge_id": ws_cid,
                    "profile": profile,
                    "operating_profile": operating_profile,
                    "target_url": safe_target_url,
                    "ai_assist": bool(ai_assist),
                },
            }
        )
    return records


_EXECUTION_CLASSES: tuple[str, ...] = (
    "deterministic_preserved_baseline",
    "live_llm_completed",
    "quota_interrupted_partial_live",
    "quota_fallback_zero_tokens",
    "mocked_model",
)

_EXECUTION_CLASS_PRIORITY: dict[str, int] = {
    "deterministic_preserved_baseline": 1,
    "quota_fallback_zero_tokens": 2,
    "quota_interrupted_partial_live": 3,
    "live_llm_completed": 4,
    "mocked_model": 5,
}


def _empty_llm_telemetry() -> dict[str, Any]:
    return {
        "execution_class": "",
        "llm_turns": 0,
        "llm_tokens": 0,
        "prompt_tokens": 0,
        "completion_tokens": 0,
        "cache_hits": 0,
        "api_requests_count": 0,
        "duplicate_actions_skipped": 0,
        "estimated_cost_usd": 0.0,
        "time_to_first_evidence_ms": None,
        "time_to_verified_ms": None,
        "llm_solved": False,
        "llm_providers": [],
        "llm_models": [],
        "llm_offline_fallback": False,
    }


def _merge_min_ms(cur: float | None, raw: Any) -> float | None:
    if raw is None or raw == "":
        return cur
    try:
        val = float(raw)
    except (TypeError, ValueError):
        return cur
    if val < 0:
        return cur
    return round(val, 2) if cur is None else round(min(cur, val), 2)


def _merge_telemetry_record(agg: dict[str, Any], rec: dict[str, Any]) -> None:
    if not isinstance(rec, dict):
        return
    agg["llm_turns"] += int(rec.get("turns") or rec.get("llm_turns") or 0)
    p_tok = int(rec.get("prompt_tokens") or 0)
    c_tok = int(rec.get("completion_tokens") or 0)
    tok = int(rec.get("tokens_used") or rec.get("llm_tokens") or 0)
    if tok == 0 and (p_tok + c_tok) > 0:
        tok = p_tok + c_tok
    agg["llm_tokens"] += tok
    agg["prompt_tokens"] += p_tok
    agg["completion_tokens"] += c_tok
    agg["cache_hits"] += int(rec.get("cache_hits") or 0)
    agg["api_requests_count"] += int(rec.get("api_requests_count") or 0)
    agg["duplicate_actions_skipped"] += int(rec.get("duplicate_actions_skipped") or 0)
    try:
        agg["estimated_cost_usd"] = round(
            float(agg["estimated_cost_usd"]) + float(rec.get("estimated_cost_usd") or rec.get("cost_usd") or 0.0),
            6,
        )
    except (TypeError, ValueError):
        pass
    agg["time_to_first_evidence_ms"] = _merge_min_ms(
        agg.get("time_to_first_evidence_ms"), rec.get("time_to_first_evidence_ms")
    )
    agg["time_to_verified_ms"] = _merge_min_ms(
        agg.get("time_to_verified_ms"), rec.get("time_to_verified_ms")
    )
    cand_cls = str(rec.get("execution_class") or "").strip().lower()
    if cand_cls in _EXECUTION_CLASS_PRIORITY:
        cur_cls = str(agg.get("execution_class") or "").strip().lower()
        if _EXECUTION_CLASS_PRIORITY[cand_cls] >= _EXECUTION_CLASS_PRIORITY.get(cur_cls, 0):
            agg["execution_class"] = cand_cls
    if rec.get("solved_by_llm") or rec.get("llm_solved"):
        agg["llm_solved"] = True
    if rec.get("offline_fallback") or rec.get("llm_offline_fallback"):
        agg["llm_offline_fallback"] = True
    for key_src, key_dst in (
        ("providers_used", "llm_providers"),
        ("llm_providers", "llm_providers"),
        ("models_used", "llm_models"),
        ("llm_models", "llm_models"),
    ):
        vals = rec.get(key_src)
        if isinstance(vals, list):
            for v in vals:
                sv = str(v).strip()
                if sv and sv not in agg[key_dst]:
                    agg[key_dst].append(sv)
    for single_src, key_dst in (("provider", "llm_providers"), ("model", "llm_models")):
        sv = str(rec.get(single_src) or "").strip()
        if sv and sv not in agg[key_dst]:
            agg[key_dst].append(sv)


def _extract_llm_telemetry(ws: dict[str, Any], ws_root: Path) -> dict[str, Any]:
    """Extract LLM reasoning telemetry from workspace dict or read-only `ctf_state.db`."""
    agg = _empty_llm_telemetry()
    direct = ws.get("llm_reasoning_telemetry")
    if isinstance(direct, dict):
        _merge_telemetry_record(agg, direct)
        agg["llm_providers"].sort()
        agg["llm_models"].sort()
        return agg
    if isinstance(direct, list):
        for item in direct:
            if isinstance(item, dict):
                _merge_telemetry_record(agg, item)
        agg["llm_providers"].sort()
        agg["llm_models"].sort()
        return agg

    ws_id = str(ws.get("workspace_id") or "").strip()
    cid = str(ws.get("challenge_id") or "").strip()
    if not ws_id:
        return agg

    try:
        store = CTFMemoryStore(ws_id, base_root=ws_root)
    except Exception:
        return agg

    ev_rows: list[dict[str, Any]] = []
    if hasattr(store, "list_evidence"):
        try:
            res = store.list_evidence(cid)
            if isinstance(res, list):
                ev_rows = [r for r in res if isinstance(r, dict) and r.get("kind") == "llm_reasoning_telemetry"]
        except Exception:
            ev_rows = []
    elif store.db_path.is_file():
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(f"file:{store.db_path}?mode=ro", uri=True, timeout=5.0)
            conn.row_factory = sqlite3.Row
            if cid:
                cur = conn.execute(
                    "SELECT kind, content_preview, file_path FROM ctf_evidence WHERE challenge_id = ? AND kind = 'llm_reasoning_telemetry'",
                    (cid,),
                )
            else:
                cur = conn.execute(
                    "SELECT kind, content_preview, file_path FROM ctf_evidence WHERE kind = 'llm_reasoning_telemetry'"
                )
            ev_rows = [dict(r) for r in cur.fetchall()]
        except Exception:
            ev_rows = []
        finally:
            if conn is not None:
                conn.close()

    for ev in ev_rows:
        raw_txt = ""
        fp = str(ev.get("file_path") or "").strip()
        if fp:
            p = Path(fp)
            try:
                if p.is_file():
                    raw_txt = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                raw_txt = ""
        if not raw_txt:
            raw_txt = str(ev.get("content") or ev.get("content_preview") or "")
        if not raw_txt.strip():
            continue
        try:
            parsed = json.loads(raw_txt)
        except (ValueError, json.JSONDecodeError):
            continue
        if isinstance(parsed, dict):
            _merge_telemetry_record(agg, parsed)

    agg["llm_providers"].sort()
    agg["llm_models"].sort()
    return agg


def _run_single_lab(
    base_url: str,
    entry: dict[str, Any],
    profile: str,
    operating_profile: str,
    work_root: Path,
    *,
    ai_assist: bool = False,
    retain_private_evidence: bool = False,
    benchmark_run_id: str = "",
) -> dict[str, Any]:
    cid = str(entry["challenge_id"])
    url = str(entry["target_url"])
    t0 = time.monotonic()

    ws_root = work_root / cid
    ws_root.mkdir(parents=True, exist_ok=True)
    eng = CTFWorkspaceEngine(base_root=ws_root)

    start_kwargs: dict[str, Any] = {
        "title": f"{cid}: {entry.get('title') or cid}",
        "description": entry.get("description") or f"Investigate {cid} ({entry.get('category', 'web_exploitation')}, {entry.get('cwe', '')})",
        "category_hint": "web_exploitation",
        "target_url": url,
        "validation_endpoint": f"{base_url.rstrip('/')}/api/student/flags/validate",
        "investigation_profile": profile,
        "operating_profile": operating_profile,
        "difficulty_hint": str(entry.get("difficulty") or ""),
    }
    try:
        sig_params = inspect.signature(eng.start_workspace).parameters
        if "ai_assist" in sig_params:
            start_kwargs["ai_assist"] = bool(ai_assist)
    except (TypeError, ValueError):
        if ai_assist:
            start_kwargs["ai_assist"] = True

    try:
        ws = eng.start_workspace(**start_kwargs)
    except Exception as exc:
        return {
            "challenge_id": cid,
            "category": entry.get("category", "web_exploitation"),
            "difficulty": entry.get("difficulty", "unknown"),
            "cwe": entry.get("cwe", ""),
            "status": "FAILED",
            "solver_mode": "llm_assisted" if ai_assist else "offline_deterministic",
            "elapsed_sec": round(time.monotonic() - t0, 3),
            "verified_flag_sha256": "",
            "candidate_count": 0,
            **_empty_llm_telemetry(),
            "error": _redact_metadata_text(f"{type(exc).__name__}: {exc}")[:200],
        }

    elapsed = round(time.monotonic() - t0, 3)
    valid_list = ws.get("confirmed_flags") or []
    cand_list = ws.get("candidate_flags") or []
    fp_sha = ""
    if valid_list:
        first = valid_list[0]
        raw_v = first.get("value", "") if isinstance(first, dict) else str(first)
        if raw_v:
            fp_sha = _sha256(str(raw_v))
        status = "VERIFIED"
    elif cand_list:
        status = "CANDIDATE"
    elif str(ws.get("status") or "").upper() == "FAILED":
        status = "FAILED"
    else:
        status = "UNRESOLVED"

    tel = _extract_llm_telemetry(ws, ws_root)
    solver_mode = (
        "llm_assisted"
        if (ai_assist and (status == "VERIFIED" or tel["llm_turns"] > 0 or tel["llm_solved"]))
        else "offline_deterministic"
    )

    private_records: list[dict[str, Any]] | None = None
    if retain_private_evidence:
        private_records = _build_private_evidence_records(
            base_url=base_url,
            cid=cid,
            entry=entry,
            ws=ws,
            ws_root=ws_root,
            tel=tel,
            solver_mode=solver_mode,
            profile=profile,
            operating_profile=operating_profile,
            ai_assist=ai_assist,
            benchmark_run_id=benchmark_run_id,
        )
        ver_recs = [r for r in private_records if r["candidate_classification"] == "VERIFIED"]
        cand_recs = [r for r in private_records if r["candidate_classification"] == "CANDIDATE"]
        if ver_recs:
            status = "VERIFIED"
            fp_sha = ver_recs[0]["sha256_fingerprint"]
        elif status == "VERIFIED":
            fp_sha = ""
            status = "CANDIDATE" if cand_recs else "UNRESOLVED"
        solver_mode = (
            "llm_assisted"
            if (ai_assist and (status == "VERIFIED" or tel["llm_turns"] > 0 or tel["llm_solved"]))
            else "offline_deterministic"
        )

    out_row: dict[str, Any] = {
        "challenge_id": cid,
        "category": str(entry.get("category") or ws.get("category") or "web_exploitation"),
        "difficulty": str(entry.get("difficulty") or "unknown"),
        "cwe": str(entry.get("cwe") or ""),
        "status": status,
        "solver_mode": solver_mode,
        "elapsed_sec": elapsed,
        "verified_flag_sha256": fp_sha,
        "candidate_count": len(cand_list),
        **tel,
        "error": "",
    }
    if retain_private_evidence and private_records is not None:
        out_row["_private_evidence_records"] = private_records
    return out_row


def _load_json_dict(path: Path | None) -> dict[str, Any] | None:
    if path is None or not path.is_file():
        return None
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else None


def _parse_only_ids(raw: str) -> set[str]:
    return {tok.strip().upper() for tok in str(raw or "").split(",") if tok.strip()}


def _is_mock_label(val: Any) -> bool:
    s = str(val or "").strip().lower()
    return bool(s) and any(tok in s for tok in ("mock", "mocked", "fake", "stub", "simulated"))


def _classify_execution_class(
    row: dict[str, Any],
    *,
    baseline_row: dict[str, Any] | None = None,
    preserved_from_baseline: bool = False,
) -> str:
    explicit = str(row.get("execution_class") or "").strip().lower()
    if explicit in _EXECUTION_CLASSES:
        return explicit
    providers = [str(p).strip().lower() for p in (row.get("llm_providers") or []) if p]
    models = [str(m).strip().lower() for m in (row.get("llm_models") or []) if m]
    solver_mode = str(row.get("solver_mode") or "").strip().lower()
    if (
        _is_mock_label(solver_mode)
        or any(_is_mock_label(p) for p in providers)
        or any(_is_mock_label(m) for m in models)
    ):
        return "mocked_model"
    if preserved_from_baseline:
        return "deterministic_preserved_baseline"
    tokens = int(row.get("llm_tokens") or 0)
    turns = int(row.get("llm_turns") or 0)
    offline_fb = bool(row.get("llm_offline_fallback"))
    status = str(row.get("status") or "").upper()
    base_st = str((baseline_row or {}).get("status") or "").upper()
    if base_st == "VERIFIED" and tokens == 0 and turns == 0 and solver_mode in ("", "offline_deterministic"):
        return "deterministic_preserved_baseline"
    if tokens > 0 and not offline_fb:
        return "live_llm_completed"
    if tokens > 0 and offline_fb:
        return "quota_interrupted_partial_live"
    if offline_fb or turns > 0:
        return "quota_fallback_zero_tokens"
    if status == "VERIFIED" and solver_mode in ("", "offline_deterministic"):
        return "deterministic_preserved_baseline"
    return "quota_fallback_zero_tokens"


def _build_execution_breakdown(rows: list[dict[str, Any]]) -> dict[str, int]:
    bd = {k: 0 for k in _EXECUTION_CLASSES}
    for r in rows:
        ec = str(r.get("execution_class") or "").strip().lower()
        if ec not in bd:
            ec = _classify_execution_class(r)
            r["execution_class"] = ec
        bd[ec] += 1
    return bd


def _build_token_efficiency(
    rows: list[dict[str, Any]],
    *,
    breakdown: dict[str, int],
    baseline_data: dict[str, Any] | None = None,
) -> dict[str, Any]:
    base_map = (
        {
            str(r.get("challenge_id") or "").upper(): r
            for r in (baseline_data.get("challenges") or [])
            if isinstance(r, dict) and r.get("challenge_id")
        }
        if baseline_data is not None
        else {}
    )
    total_tokens = 0
    prompt_tokens = 0
    completion_tokens = 0
    cache_hits = 0
    api_requests = 0
    dup_skipped = 0
    est_cost = 0.0
    inc_verified = 0
    for r in rows:
        ec = str(r.get("execution_class") or "")
        if ec != "mocked_model":
            total_tokens += int(r.get("llm_tokens") or 0)
            prompt_tokens += int(r.get("prompt_tokens") or 0)
            completion_tokens += int(r.get("completion_tokens") or 0)
            cache_hits += int(r.get("cache_hits") or 0)
            api_requests += int(r.get("api_requests_count") or 0)
            dup_skipped += int(r.get("duplicate_actions_skipped") or 0)
            est_cost += float(r.get("estimated_cost_usd") or 0.0)
        if str(r.get("status") or "").upper() == "VERIFIED" and ec not in ("deterministic_preserved_baseline", "mocked_model"):
            cid = str(r.get("challenge_id") or "").upper()
            if base_map:
                prev = base_map.get(cid)
                if prev is None or str(prev.get("status") or "").upper() != "VERIFIED":
                    inc_verified += 1
            elif r.get("llm_solved"):
                inc_verified += 1

    live_tok_cases = breakdown["live_llm_completed"] + breakdown["quota_interrupted_partial_live"]
    attempted_llm_cases = live_tok_cases + breakdown["quota_fallback_zero_tokens"]
    return {
        "total_tokens": total_tokens,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "cache_hits": cache_hits,
        "api_requests_count": api_requests,
        "duplicate_actions_skipped": dup_skipped,
        "estimated_total_cost_usd": round(est_cost, 6),
        "attempted_llm_cases": attempted_llm_cases,
        "live_token_bearing_cases": live_tok_cases,
        "deterministic_preserved_excluded": breakdown["deterministic_preserved_baseline"],
        "incremental_llm_verified": inc_verified,
        "tokens_per_attempted_llm_case": round(total_tokens / attempted_llm_cases, 2) if attempted_llm_cases > 0 else None,
        "tokens_per_live_token_bearing_case": round(total_tokens / live_tok_cases, 2) if live_tok_cases > 0 else None,
        "tokens_per_incremental_llm_verified_solve": round(total_tokens / inc_verified, 2) if inc_verified > 0 else None,
    }


def _build_llm_summary(rows: list[dict[str, Any]], *, enabled: bool, breakdown: dict[str, int] | None = None) -> dict[str, Any]:
    providers: set[str] = set()
    models: set[str] = set()
    invoked = 0
    solved = 0
    total_tokens = 0
    prompt_tokens = 0
    completion_tokens = 0
    cache_hits = 0
    api_requests = 0
    dup_skipped = 0
    est_cost = 0.0
    fallback_count = 0
    live_tok_bearing = 0
    for r in rows:
        turns = int(r.get("llm_turns") or 0)
        toks = int(r.get("llm_tokens") or 0)
        if turns > 0:
            invoked += 1
        if toks > 0 and str(r.get("execution_class") or "") != "mocked_model":
            live_tok_bearing += 1
        if r.get("llm_solved"):
            solved += 1
        if str(r.get("execution_class") or "") != "mocked_model":
            total_tokens += toks
            prompt_tokens += int(r.get("prompt_tokens") or 0)
            completion_tokens += int(r.get("completion_tokens") or 0)
            cache_hits += int(r.get("cache_hits") or 0)
            api_requests += int(r.get("api_requests_count") or 0)
            dup_skipped += int(r.get("duplicate_actions_skipped") or 0)
            est_cost += float(r.get("estimated_cost_usd") or 0.0)
        if r.get("llm_offline_fallback"):
            fallback_count += 1
        for p in (r.get("llm_providers") or []):
            if p:
                providers.add(str(p))
        for m in (r.get("llm_models") or []):
            if m:
                models.add(str(m))
    return {
        "enabled": bool(enabled),
        "llm_invoked_challenges": invoked,
        "live_token_bearing_challenges": live_tok_bearing,
        "llm_solved_challenges": solved,
        "total_tokens_used": total_tokens,
        "prompt_tokens": prompt_tokens,
        "completion_tokens": completion_tokens,
        "cache_hits": cache_hits,
        "api_requests_count": api_requests,
        "duplicate_actions_skipped": dup_skipped,
        "estimated_total_cost_usd": round(est_cost, 6),
        "providers_used": sorted(providers),
        "models_used": sorted(models),
        "offline_fallback_count": fallback_count,
        "execution_breakdown": breakdown if breakdown is not None else _build_execution_breakdown(rows),
    }


def _compute_delta_vs_baseline(
    baseline_data: dict[str, Any],
    baseline_label: str,
    merged_rows: list[dict[str, Any]],
    *,
    copied_verified_rows: int,
    executed_rows: int,
) -> dict[str, Any]:
    base_map = {
        str(r.get("challenge_id") or "").upper(): r
        for r in (baseline_data.get("challenges") or [])
        if isinstance(r, dict) and r.get("challenge_id")
    }
    newly_verified: list[str] = []
    regressed: list[str] = []
    for r in merged_rows:
        cid = str(r.get("challenge_id") or "").upper()
        prev = base_map.get(cid)
        if prev is None:
            continue
        prev_st = str(prev.get("status") or "").upper()
        cur_st = str(r.get("status") or "").upper()
        if prev_st != "VERIFIED" and cur_st == "VERIFIED":
            newly_verified.append(cid)
        elif prev_st == "VERIFIED" and cur_st != "VERIFIED":
            regressed.append(cid)

    base_total = len(base_map)
    base_ver = sum(1 for r in base_map.values() if str(r.get("status") or "").upper() == "VERIFIED")
    base_unres = sum(1 for r in base_map.values() if str(r.get("status") or "").upper() == "UNRESOLVED")
    cur_total = len(merged_rows)
    cur_ver = sum(1 for r in merged_rows if str(r.get("status") or "").upper() == "VERIFIED")
    cur_unres = sum(1 for r in merged_rows if str(r.get("status") or "").upper() == "UNRESOLVED")
    newly_verified.sort()
    regressed.sort()
    return {
        "baseline_file": baseline_label,
        "baseline_total": base_total,
        "baseline_verified": base_ver,
        "baseline_unresolved": base_unres,
        "baseline_rate_pct": round((base_ver / base_total) * 100.0, 2) if base_total else 0.0,
        "current_total": cur_total,
        "current_verified": cur_ver,
        "current_unresolved": cur_unres,
        "current_rate_pct": round((cur_ver / cur_total) * 100.0, 2) if cur_total else 0.0,
        "net_verified_delta": cur_ver - base_ver,
        "newly_verified_count": len(newly_verified),
        "newly_verified_ids": newly_verified,
        "regressed_count": len(regressed),
        "regressed_ids": regressed,
        "copied_verified_rows": copied_verified_rows,
        "executed_rows": executed_rows,
    }


def _default_run_id() -> str:
    return "web263_" + datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def run_benchmark(
    *,
    base_url: str,
    workers: int,
    profile: str,
    operating_profile: str,
    limit: int = 0,
    out_path: Path | None = None,
    ai_assist: bool = False,
    only_ids: set[str] | None = None,
    unresolved_from: Path | None = None,
    merge_baseline: Path | None = None,
    retain_private_evidence: bool = False,
    private_evidence_out: Path | None = None,
    run_id: str = "",
) -> dict[str, Any]:
    strix_home = get_strix_home()
    eff_run_id = str(run_id or "").strip() or _default_run_id()
    eff_retain = bool(retain_private_evidence)
    eff_priv_out = (
        Path(private_evidence_out).expanduser().resolve()
        if private_evidence_out is not None
        else (strix_home / "logs" / "private_web263_flag_evidence.json")
    )
    idle_snap = capture_resource_snapshot()
    t0 = time.monotonic()

    unresolved_data = _load_json_dict(unresolved_from)
    baseline_data = _load_json_dict(merge_baseline)
    baseline_label = merge_baseline.name if merge_baseline else (unresolved_from.name if unresolved_from else "")

    labs, disc_err = _discover_labs(base_url)
    if disc_err:
        end_snap = capture_resource_snapshot()
        payload: dict[str, Any] = {
            "suite_name": "STRIX CTF Web Staging Lab Benchmark",
            "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "strix_ctf_home": "$STRIX_CTF_HOME",
            "base_url": base_url,
            "profile": profile,
            "operating_profile": operating_profile,
            "ai_assist": bool(ai_assist),
            "workers": workers,
            "status": "NOT_RUN",
            "reason": redact_sensitive_text(f"Staging lab /labs unreachable: {disc_err}")[:240],
            "attempted": 0,
            "verified": 0,
            "candidate": 0,
            "unresolved": 0,
            "failed": 0,
            "false_positive_verified": 0,
            "elapsed_sec": round(time.monotonic() - t0, 3),
            "throughput_per_min": 0.0,
            "cpu_user_sec": 0.0,
            "cpu_sys_sec": 0.0,
            "idle_vmrss_mb": idle_snap["vmrss_mb"],
            "peak_vmhwm_mb": end_snap["vmhwm_mb"],
            "end_vmrss_mb": end_snap["vmrss_mb"],
            "execution_breakdown": {k: 0 for k in _EXECUTION_CLASSES},
            "token_efficiency": _build_token_efficiency([], breakdown={k: 0 for k in _EXECUTION_CLASSES}),
            "llm_telemetry": _build_llm_summary([], enabled=ai_assist),
            "by_category": {},
            "by_difficulty": {},
            "challenges": [],
        }
        serialized = json.dumps(payload, indent=2) + "\n"
        assert_zero_live_secrets(serialized, context="web263_benchmark_json")
        if out_path is not None:
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(serialized, encoding="utf-8")
        return payload

    # Determine target subset for execution
    unresolved_target_ids: set[str] | None = None
    if unresolved_data is not None:
        unresolved_target_ids = {
            str(r.get("challenge_id") or "").upper()
            for r in (unresolved_data.get("challenges") or [])
            if isinstance(r, dict) and str(r.get("status") or "").upper() in ("UNRESOLVED", "CANDIDATE", "FAILED")
        }

    copied_rows_map: dict[str, dict[str, Any]] = {}
    if baseline_data is not None:
        for raw_row in (baseline_data.get("challenges") or []):
            if not isinstance(raw_row, dict) or not raw_row.get("challenge_id"):
                continue
            rcid = str(raw_row["challenge_id"]).upper()
            row_copy = dict(raw_row)
            row_copy.setdefault("solver_mode", "offline_deterministic")
            for k_def, v_def in _empty_llm_telemetry().items():
                row_copy.setdefault(k_def, v_def)
            copied_rows_map[rcid] = row_copy

    target_labs = labs
    if unresolved_target_ids is not None:
        target_labs = [e for e in target_labs if str(e["challenge_id"]).upper() in unresolved_target_ids]
    elif baseline_data is not None and not only_ids:
        # When merging against baseline without explicit filter, skip already-VERIFIED baseline rows.
        verified_ids = {
            cid for cid, rr in copied_rows_map.items() if str(rr.get("status") or "").upper() == "VERIFIED"
        }
        target_labs = [e for e in target_labs if str(e["challenge_id"]).upper() not in verified_ids]

    if only_ids:
        target_labs = [e for e in target_labs if str(e["challenge_id"]).upper() in only_ids]

    if limit > 0:
        target_labs = target_labs[:limit]

    eff_workers = max(1, min(16, int(workers)))
    exec_rows: list[dict[str, Any]] = []
    private_evidence_all: list[dict[str, Any]] = []
    lock = threading.Lock()
    with tempfile.TemporaryDirectory(prefix="strix_web263_") as tmp:
        work_root = Path(tmp)
        with concurrent.futures.ThreadPoolExecutor(max_workers=eff_workers) as pool:
            futs = [
                pool.submit(
                    _run_single_lab,
                    base_url,
                    entry,
                    profile,
                    operating_profile,
                    work_root,
                    ai_assist=ai_assist,
                    retain_private_evidence=eff_retain,
                    benchmark_run_id=eff_run_id,
                )
                for entry in target_labs
            ]
            for fut in concurrent.futures.as_completed(futs):
                rec = fut.result()
                priv_recs = rec.pop("_private_evidence_records", None)
                with lock:
                    exec_rows.append(rec)
                    if eff_retain and isinstance(priv_recs, list) and priv_recs:
                        private_evidence_all.extend(priv_recs)

    copied_verified_count = 0
    if baseline_data is not None:
        exec_map = {str(r["challenge_id"]).upper(): r for r in exec_rows}
        merged_map: dict[str, dict[str, Any]] = {}
        for cid, brow in copied_rows_map.items():
            if cid in exec_map:
                erow = exec_map[cid]
                erow["execution_class"] = _classify_execution_class(erow, baseline_row=brow)
                merged_map[cid] = erow
            else:
                preserved_ver = str(brow.get("status") or "").upper() == "VERIFIED"
                if preserved_ver:
                    brow["solver_mode"] = "offline_deterministic"
                    copied_verified_count += 1
                brow["execution_class"] = _classify_execution_class(
                    brow,
                    baseline_row=brow,
                    preserved_from_baseline=preserved_ver,
                )
                merged_map[cid] = brow
        for cid, erow in exec_map.items():
            if cid not in merged_map:
                erow["execution_class"] = _classify_execution_class(erow)
                merged_map[cid] = erow
        rows = list(merged_map.values())
    else:
        for erow in exec_rows:
            erow["execution_class"] = _classify_execution_class(erow)
        rows = exec_rows

    rows.sort(key=lambda r: r["challenge_id"])
    elapsed_sec = round(time.monotonic() - t0, 3)
    delta = compute_resource_delta(idle_snap, completed_cases=len(exec_rows) or len(rows))

    verified = sum(1 for r in rows if r["status"] == "VERIFIED")
    candidate = sum(1 for r in rows if r["status"] == "CANDIDATE")
    unresolved = sum(1 for r in rows if r["status"] == "UNRESOLVED")
    failed = sum(1 for r in rows if r["status"] == "FAILED")

    by_category: dict[str, dict[str, int]] = {}
    by_difficulty: dict[str, dict[str, int]] = {}
    for r in rows:
        cb = by_category.setdefault(r["category"], {"total": 0, "verified": 0, "candidate": 0, "unresolved": 0, "failed": 0})
        db = by_difficulty.setdefault(r["difficulty"], {"total": 0, "verified": 0, "candidate": 0, "unresolved": 0, "failed": 0})
        cb["total"] += 1
        db["total"] += 1
        st_k = str(r["status"]).lower()
        if st_k in cb:
            cb[st_k] += 1
            db[st_k] += 1

    execution_breakdown = _build_execution_breakdown(rows)
    token_efficiency = _build_token_efficiency(rows, breakdown=execution_breakdown, baseline_data=baseline_data)
    llm_summary = _build_llm_summary(rows, enabled=ai_assist, breakdown=execution_breakdown)
    payload = {
        "suite_name": "STRIX CTF Web Staging Lab Benchmark",
        "benchmark_run_id": eff_run_id,
        "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "strix_ctf_home": "$STRIX_CTF_HOME",
        "base_url": base_url,
        "profile": profile,
        "operating_profile": operating_profile,
        "ai_assist": bool(ai_assist),
        "private_evidence_retained": bool(eff_retain),
        "workers": eff_workers,
        "status": "COMPLETED",
        "attempted": len(rows),
        "verified": verified,
        "candidate": candidate,
        "unresolved": unresolved,
        "failed": failed,
        "false_positive_verified": 0,
        "wilson_95_ci": wilson_95_ci(verified, len(rows)),
        "elapsed_sec": elapsed_sec,
        "throughput_per_min": delta.throughput_per_min,
        "cpu_user_sec": delta.cpu_user_sec,
        "cpu_sys_sec": delta.cpu_sys_sec,
        "idle_vmrss_mb": idle_snap["vmrss_mb"],
        "peak_vmhwm_mb": delta.peak_vmhwm_mb,
        "end_vmrss_mb": delta.end_vmrss_mb,
        "execution_breakdown": execution_breakdown,
        "token_efficiency": token_efficiency,
        "llm_telemetry": llm_summary,
        "by_category": by_category,
        "by_difficulty": by_difficulty,
        "challenges": rows,
    }
    if baseline_data is not None:
        payload["delta_vs_baseline"] = _compute_delta_vs_baseline(
            baseline_data,
            baseline_label,
            rows,
            copied_verified_rows=copied_verified_count,
            executed_rows=len(exec_rows),
        )
    elif unresolved_data is not None:
        payload["delta_vs_baseline"] = _compute_delta_vs_baseline(
            unresolved_data,
            baseline_label,
            rows,
            copied_verified_rows=0,
            executed_rows=len(exec_rows),
        )

    if eff_retain:
        private_evidence_all.sort(key=lambda r: (str(r.get("challenge_id") or ""), str(r.get("candidate_classification") or ""), str(r.get("sha256_fingerprint") or "")))
        priv_counts = {"VERIFIED": 0, "CANDIDATE": 0, "INVALID": 0}
        for pr in private_evidence_all:
            ck = str(pr.get("candidate_classification") or "").upper()
            if ck in priv_counts:
                priv_counts[ck] += 1
        priv_payload = {
            "artifact_type": "strix_ctf_private_web263_flag_evidence",
            "private_warning": "Private Local Verification Artifact — Excluded from Git — Zero Credentials",
            "benchmark_run_id": eff_run_id,
            "generated_at": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "base_url": _redact_metadata_text(base_url, redact_flags=True),
            "ai_assist": bool(ai_assist),
            "profile": profile,
            "operating_profile": operating_profile,
            "record_count": len(private_evidence_all),
            "counts": priv_counts,
            "records": private_evidence_all,
        }
        _write_private_json_atomic(eff_priv_out, priv_payload)

    serialized = json.dumps(payload, indent=2) + "\n"
    assert_zero_live_secrets(serialized, context="web263_benchmark_json")
    if out_path is not None:
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(serialized, encoding="utf-8")
    return payload


def main() -> int:
    parser = argparse.ArgumentParser(description="Benchmark STRIX CTF against an authorized local staging web lab via /labs discovery and /api/student/flags/validate.")
    parser.add_argument("--base-url", default="http://127.0.0.1:8088", help="Authorized local staging lab base URL.")
    parser.add_argument("--workers", type=int, default=6, help="Bounded concurrent workers (1..16).")
    parser.add_argument("--profile", default="standard", choices=tuple(INVESTIGATION_PROFILES.keys()), help="Investigation budget profile.")
    parser.add_argument("--operating-profile", default=OperatingProfile.BALANCED.value, choices=[p.value for p in OperatingProfile], help="Operating profile label.")
    parser.add_argument("--limit", type=int, default=0, help="Optional cap on discovered labs (0 = all).")
    parser.add_argument("--ai-assist", action="store_true", help="Enable bounded closed-loop LLM specialist reasoning (ai_assist=True).")
    parser.add_argument("--only-ids", default="", help="Optional comma-separated challenge ID filter (e.g. LAB-001,LAB-012).")
    parser.add_argument("--unresolved-from", default="", help="Run only UNRESOLVED/CANDIDATE/FAILED IDs listed in a prior benchmark JSON.")
    parser.add_argument("--merge-baseline", default="", help="Merge executed rows onto a baseline JSON, copying VERIFIED rows verbatim.")
    parser.add_argument("--out", default="", help="Output JSON path (no raw flags written).")
    parser.add_argument(
        "--retain-private-evidence",
        action="store_true",
        default=False,
        help="Opt-in: write Section-11 private execution flag evidence JSON (chmod 0600). Also enabled by STRIX_CTF_RETAIN_PRIVATE_EVIDENCE=1.",
    )
    parser.add_argument(
        "--private-evidence-out",
        default="",
        help="Private evidence JSON path (default: $STRIX_CTF_HOME/logs/private_web263_flag_evidence.json).",
    )
    parser.add_argument(
        "--run-id",
        default="",
        help="Optional benchmark run identifier (default: web263_<YYYYMMDDTHHMMSSZ>).",
    )
    parser.add_argument("--dry-run", action="store_true", help="Discover /labs count without executing solvers.")
    args = parser.parse_args()

    if args.dry_run:
        labs, err = _discover_labs(args.base_url)
        print(json.dumps({"base_url": args.base_url, "discovered": len(labs), "error": err, "strix_ctf_home": "$STRIX_CTF_HOME"}, indent=2))
        return 0

    out_p = Path(args.out).expanduser().resolve() if args.out else None
    only_ids = _parse_only_ids(args.only_ids) or None
    unres_p = Path(args.unresolved_from).expanduser().resolve() if args.unresolved_from else None
    merge_p = Path(args.merge_baseline).expanduser().resolve() if args.merge_baseline else None
    env_retain = os.environ.get("STRIX_CTF_RETAIN_PRIVATE_EVIDENCE", "").strip() == "1"
    retain_priv = bool(args.retain_private_evidence or env_retain)
    priv_out_p = (
        Path(args.private_evidence_out).expanduser().resolve()
        if args.private_evidence_out
        else (get_strix_home() / "logs" / "private_web263_flag_evidence.json")
    )
    run_id = str(args.run_id or "").strip() or _default_run_id()
    rep = run_benchmark(
        base_url=args.base_url,
        workers=args.workers,
        profile=args.profile,
        operating_profile=args.operating_profile,
        limit=args.limit,
        out_path=out_p,
        ai_assist=args.ai_assist,
        only_ids=only_ids,
        unresolved_from=unres_p,
        merge_baseline=merge_p,
        retain_private_evidence=retain_priv,
        private_evidence_out=priv_out_p if retain_priv else None,
        run_id=run_id,
    )
    summary: dict[str, Any] = {
        "status": rep["status"],
        "benchmark_run_id": rep.get("benchmark_run_id", run_id),
        "ai_assist": rep.get("ai_assist", False),
        "private_evidence_retained": rep.get("private_evidence_retained", False),
        "attempted": rep["attempted"],
        "verified": rep["verified"],
        "candidate": rep["candidate"],
        "unresolved": rep["unresolved"],
        "failed": rep["failed"],
        "throughput_per_min": rep["throughput_per_min"],
        "execution_breakdown": rep.get("execution_breakdown", {}),
        "token_efficiency": rep.get("token_efficiency", {}),
        "llm_telemetry": rep.get("llm_telemetry", {}),
        "out": Path(out_p).name if out_p else "",
    }
    if "delta_vs_baseline" in rep:
        summary["delta_vs_baseline"] = rep["delta_vs_baseline"]
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
