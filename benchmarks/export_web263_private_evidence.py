#!/usr/bin/env python3
"""
Private 263-Row Manual Verification Artifacts Exporter
(`benchmarks/export_web263_private_evidence.py`).

Merges challenge inventory metadata, public redacted benchmark JSON(s), and
opt-in private execution evidence JSON(s) into local-only `0600` HTML and CSV
verification artifacts. Never fabricates flags: when a benchmark row claims
`VERIFIED` without a matching plaintext private evidence record for its
`verified_flag_sha256`, status is explicitly marked `EVIDENCE_NOT_AVAILABLE`.
"""
from __future__ import annotations

import argparse
import csv
import datetime
import html as html_lib
import io
import json
import os
import re
import shutil
import sys
import tempfile
from pathlib import Path
from typing import Any, Mapping, Sequence

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from strix_paths import get_strix_home  # noqa: E402

STATUS_TAXONOMY: tuple[str, ...] = (
    "VERIFIED",
    "CANDIDATE",
    "INVALID",
    "UNRESOLVED",
    "NOT_TESTED",
    "EVIDENCE_NOT_AVAILABLE",
)

CSV_COLUMNS: tuple[str, ...] = (
    "challenge_id",
    "title",
    "category",
    "difficulty",
    "status",
    "plaintext_flag",
    "sha256_fingerprint",
    "benchmark_run_id",
    "recovery_time_utc",
    "solver_mode",
    "models_and_tools",
    "validator_response",
    "source_execution_evidence",
    "workspace_association",
    "notes",
)

_AUTH_PRIORITY: dict[str, int] = {
    "VERIFIED": 3,
    "CANDIDATE": 2,
    "INVALID": 1,
}

_CREDENTIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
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
_BEARER_RE = re.compile(r"(?i)\bBearer\s+(?!\[REDACTED)[A-Za-z0-9._\-+/=]{8,}")
_SET_COOKIE_RE = re.compile(r"(?i)\bSet-Cookie\s*:(?!\s*\[REDACTED)")
_ANON_COOKIE_RE = re.compile(r"(?i)\bstrix_anon_student\s*=\s*(?!\[REDACTED)[^\s;\"'&<>]{4,}")
_STU_TOKEN_RE = re.compile(r"(?i)\bstrix_stu\s*=\s*(?!\[REDACTED)[^\s;\"'&<>]{4,}")

WARNING_BANNER = "Private Local Verification Artifact — Excluded from Git — Zero Credentials"


def _assert_zero_credentials_allow_flags(text: str, *, context: str = "private_export") -> None:
    """Block API keys, Bearer tokens, and session cookies while permitting validated CTF flags."""
    src = str(text or "")
    hits: list[str] = []
    for name, rx in _CREDENTIAL_PATTERNS:
        if rx.search(src):
            hits.append(name)
    if _BEARER_RE.search(src):
        hits.append("bearer_token")
    if _SET_COOKIE_RE.search(src):
        hits.append("set_cookie")
    if _ANON_COOKIE_RE.search(src):
        hits.append("strix_anon_student")
    if _STU_TOKEN_RE.search(src):
        hits.append("strix_stu")
    if hits:
        raise ValueError(
            f"Credential guard blocked {context}: detected [{', '.join(sorted(set(hits)))}]."
        )


def _write_private_file_atomic(path: Path, content: str) -> None:
    _assert_zero_credentials_allow_flags(content, context=path.name)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".priv_exp_", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        os.chmod(tmp_path, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            fh.write(content)
        os.replace(tmp_path, path)
        os.chmod(path, 0o600)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _load_json(path: Path | None) -> dict[str, Any]:
    if path is None or not path.is_file():
        return {}
    data = json.loads(path.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def _compact_json(val: Any) -> str:
    if val is None or val == "" or val == {} or val == []:
        return ""
    if isinstance(val, str):
        return val
    return json.dumps(val, ensure_ascii=False, sort_keys=True)


def _format_models_and_tools(ev_rec: Mapping[str, Any] | None, bench_row: Mapping[str, Any] | None) -> str:
    parts: list[str] = []
    if ev_rec and isinstance(ev_rec.get("model_and_tool_observations"), Mapping):
        obs = ev_rec["model_and_tool_observations"]
        provs = [str(x) for x in (obs.get("llm_providers") or []) if x]
        models = [str(x) for x in (obs.get("llm_models") or []) if x]
        tools = [str(x) for x in (obs.get("tools_executed") or []) if x]
        if provs:
            parts.append("providers=" + ",".join(provs))
        if models:
            parts.append("models=" + ",".join(models))
        if obs.get("llm_turns"):
            parts.append(f"turns={obs.get('llm_turns')}")
        if obs.get("llm_tokens"):
            parts.append(f"tokens={obs.get('llm_tokens')}")
        if tools:
            parts.append("tools=" + ",".join(tools[:12]))
    elif bench_row:
        provs = [str(x) for x in (bench_row.get("llm_providers") or []) if x]
        models = [str(x) for x in (bench_row.get("llm_models") or []) if x]
        if provs:
            parts.append("providers=" + ",".join(provs))
        if models:
            parts.append("models=" + ",".join(models))
        if bench_row.get("llm_turns"):
            parts.append(f"turns={bench_row.get('llm_turns')}")
        if bench_row.get("llm_tokens"):
            parts.append(f"tokens={bench_row.get('llm_tokens')}")
    return "; ".join(parts)


def _sort_challenge_id(cid: str) -> tuple[int, str]:
    m = re.match(r"^LAB-(\d+)$", cid.upper())
    if m:
        return (0, f"{int(m.group(1)):06d}")
    return (1, cid.upper())


def _select_best_evidence(
    records: list[dict[str, Any]],
    *,
    expected_sha: str = "",
) -> dict[str, Any] | None:
    if not records:
        return None
    exp_low = expected_sha.strip().lower()

    def _rank(rec: Mapping[str, Any]) -> tuple[int, int, str]:
        cls = str(rec.get("candidate_classification") or "").upper()
        auth = _AUTH_PRIORITY.get(cls, 0)
        sha_match = 1 if (exp_low and str(rec.get("sha256_fingerprint") or "").strip().lower() == exp_low) else 0
        ts = str(rec.get("recovery_time_utc") or "")
        return (auth, sha_match, ts)

    return max(records, key=_rank)


def build_merged_rows(
    *,
    inventory_data: Mapping[str, Any] | None = None,
    benchmark_datasets: Sequence[Mapping[str, Any]] = (),
    private_evidence_datasets: Sequence[Mapping[str, Any]] = (),
) -> list[dict[str, str]]:
    """Merge inventory, benchmark JSON(s), and private evidence JSON(s) into normalized verification rows."""
    inv_map: dict[str, Mapping[str, Any]] = {}
    if inventory_data:
        items = inventory_data.get("challenges") or inventory_data.get("inventory") or []
        if isinstance(items, list):
            for it in items:
                if isinstance(it, Mapping) and it.get("challenge_id"):
                    inv_map[str(it["challenge_id"]).upper()] = it

    bench_map: dict[str, Mapping[str, Any]] = {}
    bench_run_map: dict[str, str] = {}
    for bdata in benchmark_datasets:
        if not isinstance(bdata, Mapping):
            continue
        b_run_id = str(bdata.get("benchmark_run_id") or "")
        for brow in (bdata.get("challenges") or []):
            if not isinstance(brow, Mapping) or not brow.get("challenge_id"):
                continue
            cid = str(brow["challenge_id"]).upper()
            prev = bench_map.get(cid)
            if prev is None:
                bench_map[cid] = brow
                bench_run_map[cid] = b_run_id
            else:
                prev_st = str(prev.get("status") or "").upper()
                cur_st = str(brow.get("status") or "").upper()
                # Prefer VERIFIED over non-VERIFIED; otherwise newer dataset wins
                rank = {"VERIFIED": 4, "CANDIDATE": 3, "UNRESOLVED": 2, "FAILED": 1}
                if rank.get(cur_st, 0) >= rank.get(prev_st, 0):
                    bench_map[cid] = brow
                    if b_run_id:
                        bench_run_map[cid] = b_run_id

    ev_by_cid: dict[str, list[dict[str, Any]]] = {}
    for pdata in private_evidence_datasets:
        if not isinstance(pdata, Mapping):
            continue
        default_run_id = str(pdata.get("benchmark_run_id") or "")
        for rec in (pdata.get("records") or []):
            if not isinstance(rec, Mapping) or not rec.get("challenge_id"):
                continue
            cid = str(rec["challenge_id"]).upper()
            rcopy = dict(rec)
            if not rcopy.get("benchmark_run_id") and default_run_id:
                rcopy["benchmark_run_id"] = default_run_id
            ev_by_cid.setdefault(cid, []).append(rcopy)

    all_ids = sorted(set(inv_map) | set(bench_map) | set(ev_by_cid), key=_sort_challenge_id)
    rows: list[dict[str, str]] = []

    for cid in all_ids:
        inv = inv_map.get(cid)
        bench = bench_map.get(cid)
        ev_list = ev_by_cid.get(cid, [])

        title = str((inv or {}).get("title") or (bench or {}).get("title") or cid)
        category = str((inv or {}).get("category") or (bench or {}).get("category") or "Unknown")
        difficulty = str((inv or {}).get("difficulty") or (bench or {}).get("difficulty") or "unknown")
        bench_status = str((bench or {}).get("status") or "").upper()
        bench_sha = str((bench or {}).get("verified_flag_sha256") or "").strip()

        best_ev = _select_best_evidence(ev_list, expected_sha=bench_sha)
        matching_ver_ev: dict[str, Any] | None = None
        if bench_status == "VERIFIED" and bench_sha:
            for r in ev_list:
                if (
                    str(r.get("candidate_classification") or "").upper() == "VERIFIED"
                    and str(r.get("sha256_fingerprint") or "").strip().lower() == bench_sha.lower()
                ):
                    matching_ver_ev = r
                    break

        plaintext_flag = ""
        sha_fp = ""
        run_id = ""
        recovery_utc = ""
        solver_mode = str((bench or {}).get("solver_mode") or "")
        validator_resp = ""
        source_ev = ""
        ws_assoc = ""
        notes_parts: list[str] = []
        chosen_ev: dict[str, Any] | None = None

        if bench_status == "VERIFIED":
            if bench_sha:
                if matching_ver_ev is not None:
                    status = "VERIFIED"
                    chosen_ev = matching_ver_ev
                else:
                    status = "EVIDENCE_NOT_AVAILABLE"
                    sha_fp = bench_sha
                    run_id = bench_run_map.get(cid, "")
                    notes_parts.append(
                        "Benchmark reported VERIFIED, but no matching plaintext private execution evidence record matches verified_flag_sha256."
                    )
                    if best_ev is not None:
                        notes_parts.append(
                            f"Available non-matching private evidence classification={best_ev.get('candidate_classification')}."
                        )
            elif best_ev is not None and str(best_ev.get("candidate_classification") or "").upper() == "VERIFIED":
                status = "VERIFIED"
                chosen_ev = best_ev
            else:
                status = "EVIDENCE_NOT_AVAILABLE"
                run_id = bench_run_map.get(cid, "")
                notes_parts.append(
                    "Benchmark reported VERIFIED without a plaintext private execution evidence record."
                )
        elif best_ev is not None:
            bcls = str(best_ev.get("candidate_classification") or "").upper()
            if bcls == "VERIFIED":
                status = "VERIFIED"
                chosen_ev = best_ev
            elif bcls == "CANDIDATE":
                status = "CANDIDATE"
                chosen_ev = best_ev
            else:
                status = "INVALID"
                chosen_ev = best_ev
        elif bench is not None:
            run_id = bench_run_map.get(cid, "")
            if bench_status == "CANDIDATE":
                status = "CANDIDATE"
                notes_parts.append("Benchmark recorded candidate(s), but no private plaintext evidence was retained.")
            elif bench_status in ("UNRESOLVED", "FAILED"):
                status = "UNRESOLVED"
                if bench.get("error"):
                    notes_parts.append(str(bench.get("error"))[:180])
                elif bench_status == "FAILED":
                    notes_parts.append("Benchmark execution status: FAILED.")
            elif bench_status in ("NOT_TESTED", "NOT_RUN", ""):
                status = "NOT_TESTED"
            else:
                status = "UNRESOLVED"
                notes_parts.append(f"Benchmark status: {bench_status}.")
        else:
            status = "NOT_TESTED"
            notes_parts.append("Present in inventory; not yet executed in provided benchmark JSON.")

        if chosen_ev is not None:
            plaintext_flag = str(chosen_ev.get("plaintext_flag") or "")
            sha_fp = str(chosen_ev.get("sha256_fingerprint") or "")
            run_id = str(chosen_ev.get("benchmark_run_id") or bench_run_map.get(cid, ""))
            recovery_utc = str(chosen_ev.get("recovery_time_utc") or "")
            obs = chosen_ev.get("model_and_tool_observations")
            if isinstance(obs, Mapping) and obs.get("solver_mode"):
                solver_mode = str(obs["solver_mode"])
            vresp = chosen_ev.get("independent_validator_response")
            validator_resp = _compact_json(vresp)
            source_ev = _compact_json(chosen_ev.get("source_execution_evidence"))
            ws_assoc = _compact_json(chosen_ev.get("workspace_association"))
            if isinstance(vresp, Mapping) and vresp.get("rejection_reason"):
                notes_parts.append(f"rejection_reason={vresp.get('rejection_reason')}")

        models_tools = _format_models_and_tools(chosen_ev, bench)
        rows.append(
            {
                "challenge_id": cid,
                "title": title,
                "category": category,
                "difficulty": difficulty,
                "status": status,
                "plaintext_flag": plaintext_flag,
                "sha256_fingerprint": sha_fp,
                "benchmark_run_id": run_id,
                "recovery_time_utc": recovery_utc,
                "solver_mode": solver_mode,
                "models_and_tools": models_tools,
                "validator_response": validator_resp,
                "source_execution_evidence": source_ev,
                "workspace_association": ws_assoc,
                "notes": " | ".join(notes_parts),
            }
        )

    return rows


def render_csv(rows: Sequence[Mapping[str, str]]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(CSV_COLUMNS), extrasaction="ignore", lineterminator="\n")
    writer.writeheader()
    for r in rows:
        writer.writerow({col: str(r.get(col) or "") for col in CSV_COLUMNS})
    return buf.getvalue()


def render_html(
    rows: Sequence[Mapping[str, str]],
    *,
    generated_at: str = "",
    baseline_verified_ids: set[str] | None = None,
) -> str:
    ts = generated_at or datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    base_ids = {s.upper() for s in (baseline_verified_ids or set())}
    counts: dict[str, int] = {st: 0 for st in STATUS_TAXONOMY}
    categories: set[str] = set()
    difficulties: set[str] = set()
    run_ids: set[str] = set()
    models_set: set[str] = set()
    newly_verified_count = 0
    for r in rows:
        st = str(r.get("status") or "NOT_TESTED")
        if st in counts:
            counts[st] += 1
        cat = str(r.get("category") or "").strip()
        if cat:
            categories.add(cat)
        diff = str(r.get("difficulty") or "").strip()
        if diff:
            difficulties.add(diff)
        rid = str(r.get("benchmark_run_id") or "").strip()
        if rid:
            run_ids.add(rid)
        mt = str(r.get("models_and_tools") or "").strip()
        for tok in mt.split(";"):
            t = tok.strip()
            if t:
                models_set.add(t[:64])
        if st == "VERIFIED" and base_ids and str(r.get("challenge_id") or "").upper() not in base_ids:
            newly_verified_count += 1

    def _e(val: Any) -> str:
        return html_lib.escape(str(val or ""), quote=True)

    status_options = ['<option value="">All Statuses</option>'] + [
        f'<option value="{_e(st)}">{_e(st)} ({counts[st]})</option>' for st in STATUS_TAXONOMY
    ]
    cat_options = ['<option value="">All Categories</option>'] + [
        f'<option value="{_e(c)}">{_e(c)}</option>' for c in sorted(categories)
    ]
    diff_options = ['<option value="">All Difficulties</option>'] + [
        f'<option value="{_e(d)}">{_e(d)}</option>' for d in sorted(difficulties)
    ]
    run_options = ['<option value="">All Runs</option>'] + [
        f'<option value="{_e(rid)}">{_e(rid)}</option>' for rid in sorted(run_ids)
    ]
    model_options = ['<option value="">All Models / Tools</option>'] + [
        f'<option value="{_e(m.lower())}">{_e(m)}</option>' for m in sorted(models_set)[:60]
    ]

    kpi_cards = [
        f'<div class="kpi"><div class="kpi-label">Total Challenges</div><div class="kpi-val">{len(rows)}</div></div>'
    ]
    for st in STATUS_TAXONOMY:
        kpi_cards.append(
            f'<div class="kpi kpi-{_e(st.lower())}"><div class="kpi-label">{_e(st)}</div>'
            f'<div class="kpi-val">{counts[st]}</div></div>'
        )
    if base_ids:
        kpi_cards.append(
            f'<div class="kpi kpi-verified"><div class="kpi-label">Newly Verified vs Base</div>'
            f'<div class="kpi-val">+{newly_verified_count}</div></div>'
        )

    tr_parts: list[str] = []
    for r in rows:
        st = str(r.get("status") or "NOT_TESTED")
        cid = str(r.get("challenge_id") or "")
        is_new = "1" if (st == "VERIFIED" and base_ids and cid.upper() not in base_ids) else "0"
        flag = str(r.get("plaintext_flag") or "")
        fp = str(r.get("sha256_fingerprint") or "")
        fp_short = (fp[:16] + "...") if len(fp) > 16 else fp
        if flag:
            flag_cell = (
                f'<div class="flag-wrap"><code class="flag-text">{_e(flag)}</code>'
                f'<button type="button" class="copy-btn" data-flag="{_e(flag)}" onclick="copyFlag(this)">Copy</button></div>'
            )
        else:
            flag_cell = '<span class="muted">—</span>'
        search_blob = " ".join(
            [
                cid,
                r.get("title", ""),
                r.get("category", ""),
                r.get("difficulty", ""),
                st,
                r.get("benchmark_run_id", ""),
                r.get("solver_mode", ""),
                r.get("models_and_tools", ""),
                r.get("notes", ""),
            ]
        ).lower()
        tr_parts.append(
            f'<tr data-status="{_e(st)}" data-category="{_e(r.get("category", ""))}" '
            f'data-difficulty="{_e(r.get("difficulty", ""))}" data-run="{_e(r.get("benchmark_run_id", ""))}" '
            f'data-model="{_e(str(r.get("models_and_tools", "")).lower())}" data-new="{is_new}" '
            f'data-search="{_e(search_blob)}">'
            f'<td class="mono nowrap">{_e(cid)}</td>'
            f'<td><div class="title-txt">{_e(r.get("title", ""))}</div>'
            f'<div class="sub-txt">{_e(r.get("difficulty", ""))}</div></td>'
            f'<td>{_e(r.get("category", ""))}</td>'
            f'<td><span class="badge st-{_e(st.lower())}">{_e(st)}</span></td>'
            f'<td>{flag_cell}</td>'
            f'<td class="mono small" title="{_e(fp)}">{_e(fp_short)}</td>'
            f'<td class="mono small">{_e(r.get("benchmark_run_id", ""))}'
            f'<div class="sub-txt">{_e(r.get("recovery_time_utc", ""))}</div></td>'
            f'<td class="small">{_e(r.get("solver_mode", ""))}'
            f'<div class="sub-txt">{_e(r.get("models_and_tools", ""))}</div></td>'
            f'<td class="small details-cell">{_e(r.get("validator_response", ""))}</td>'
            f'<td class="small details-cell">{_e(r.get("source_execution_evidence", ""))}'
            f'<div class="sub-txt">{_e(r.get("workspace_association", ""))}</div></td>'
            f'<td class="small">{_e(r.get("notes", ""))}</td>'
            f'</tr>'
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>STRIX CTF 263-Challenge Private Flag Verification Report</title>
<style>
  :root {{
    --bg: #0b0f17;
    --panel: #111827;
    --panel-alt: #0f1623;
    --border: #243045;
    --text: #e6edf3;
    --muted: #94a3b8;
    --accent: #22d3ee;
    --ok: #34d399;
    --warn: #fbbf24;
    --err: #f87171;
    --info: #60a5fa;
    --purple: #c084fc;
  }}
  * {{ box-sizing: border-box; }}
  body {{
    margin: 0;
    padding: 20px;
    background: var(--bg);
    color: var(--text);
    font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
    line-height: 1.45;
  }}
  .banner {{
    background: rgba(248, 113, 113, 0.14);
    border: 1px solid rgba(248, 113, 113, 0.5);
    color: #fecaca;
    padding: 12px 16px;
    border-radius: 10px;
    font-weight: 600;
    letter-spacing: 0.01em;
    margin-bottom: 18px;
    display: flex;
    justify-content: space-between;
    align-items: center;
    flex-wrap: wrap;
    gap: 8px;
  }}
  .banner span.ts {{ color: #cbd5e1; font-weight: 400; font-size: 12px; }}
  h1 {{ margin: 0 0 6px; font-size: 22px; color: var(--accent); }}
  .subtitle {{ margin: 0 0 18px; color: var(--muted); font-size: 13px; }}
  .kpis {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(150px, 1fr));
    gap: 10px;
    margin-bottom: 16px;
  }}
  .kpi {{
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px 14px;
  }}
  .kpi-label {{ font-size: 11px; text-transform: uppercase; letter-spacing: 0.05em; color: var(--muted); }}
  .kpi-val {{ font-size: 24px; font-weight: 700; margin-top: 4px; color: var(--text); }}
  .kpi-verified .kpi-val {{ color: var(--ok); }}
  .kpi-candidate .kpi-val {{ color: var(--warn); }}
  .kpi-invalid .kpi-val {{ color: var(--err); }}
  .kpi-unresolved .kpi-val {{ color: #fb923c; }}
  .kpi-not_tested .kpi-val {{ color: var(--info); }}
  .kpi-evidence_not_available .kpi-val {{ color: var(--purple); }}
  .controls {{
    display: flex;
    flex-wrap: wrap;
    gap: 10px;
    align-items: center;
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: 10px;
    padding: 12px;
    margin-bottom: 14px;
  }}
  .controls input, .controls select {{
    background: #0b1220;
    border: 1px solid #334155;
    color: var(--text);
    padding: 8px 10px;
    border-radius: 7px;
    font-size: 13px;
  }}
  .controls input {{ flex: 1; min-width: 240px; }}
  .counter {{ color: var(--muted); font-size: 12px; margin-left: auto; }}
  .table-wrap {{
    overflow-x: auto;
    border: 1px solid var(--border);
    border-radius: 10px;
    background: var(--panel);
  }}
  table {{ width: 100%; border-collapse: collapse; font-size: 12px; }}
  thead th {{
    position: sticky;
    top: 0;
    background: #161f31;
    color: #67e8f9;
    text-align: left;
    padding: 10px;
    border-bottom: 1px solid var(--border);
    white-space: nowrap;
  }}
  tbody td {{
    padding: 9px 10px;
    border-bottom: 1px solid #1d2739;
    vertical-align: top;
  }}
  tbody tr:nth-child(even) {{ background: var(--panel-alt); }}
  tbody tr:hover {{ background: #192438; }}
  .mono {{ font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }}
  .nowrap {{ white-space: nowrap; }}
  .small {{ font-size: 11px; }}
  .muted {{ color: var(--muted); }}
  .title-txt {{ font-weight: 600; color: #f1f5f9; }}
  .sub-txt {{ color: var(--muted); font-size: 11px; margin-top: 2px; word-break: break-word; }}
  .details-cell {{ max-width: 260px; word-break: break-word; color: #cbd5e1; }}
  .badge {{
    display: inline-block;
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.04em;
    white-space: nowrap;
  }}
  .st-verified {{ background: rgba(52,211,153,0.16); color: #6ee7b7; border: 1px solid rgba(52,211,153,0.45); }}
  .st-candidate {{ background: rgba(251,191,36,0.16); color: #fde68a; border: 1px solid rgba(251,191,36,0.45); }}
  .st-invalid {{ background: rgba(248,113,113,0.16); color: #fca5a5; border: 1px solid rgba(248,113,113,0.45); }}
  .st-unresolved {{ background: rgba(251,146,60,0.16); color: #fdba74; border: 1px solid rgba(251,146,60,0.45); }}
  .st-not_tested {{ background: rgba(96,165,250,0.16); color: #93c5fd; border: 1px solid rgba(96,165,250,0.45); }}
  .st-evidence_not_available {{ background: rgba(192,132,252,0.16); color: #e9d5ff; border: 1px solid rgba(192,132,252,0.45); }}
  .flag-wrap {{ display: flex; align-items: center; gap: 6px; }}
  .flag-text {{
    background: #08101c;
    border: 1px solid #26354d;
    padding: 2px 6px;
    border-radius: 5px;
    color: #a7f3d0;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 11px;
    word-break: break-all;
  }}
  .copy-btn {{
    background: #1e293b;
    color: #e2e8f0;
    border: 1px solid #475569;
    border-radius: 5px;
    padding: 3px 8px;
    font-size: 11px;
    cursor: pointer;
    white-space: nowrap;
  }}
  .copy-btn:hover {{ background: #334155; }}
</style>
</head>
<body>
  <div class="banner">
    <span>{_e(WARNING_BANNER)}</span>
    <span class="ts">Generated: {_e(ts)}</span>
  </div>
  <h1>STRIX CTF 263-Challenge Manual Verification Evidence</h1>
  <p class="subtitle">Merged execution evidence provenance for authorized local lab verification. Missing plaintext evidence is labeled EVIDENCE_NOT_AVAILABLE and never fabricated.</p>
  <div class="kpis">{"".join(kpi_cards)}</div>
  <div class="controls">
    <input id="searchInput" type="search" placeholder="Search challenge ID, title, category, run ID, model, or notes..." oninput="applyFilters()">
    <select id="statusFilter" onchange="applyFilters()">{"".join(status_options)}</select>
    <select id="categoryFilter" onchange="applyFilters()">{"".join(cat_options)}</select>
    <select id="difficultyFilter" onchange="applyFilters()">{"".join(diff_options)}</select>
    <select id="runFilter" onchange="applyFilters()">{"".join(run_options)}</select>
    <select id="modelFilter" onchange="applyFilters()">{"".join(model_options)}</select>
    <label style="font-size:12px;color:#cbd5e1;display:flex;align-items:center;gap:4px;"><input id="onlyNewFilter" type="checkbox" onchange="applyFilters()"> Newly Verified</label>
    <label style="font-size:12px;color:#cbd5e1;display:flex;align-items:center;gap:4px;"><input id="onlyUnresolvedFilter" type="checkbox" onchange="applyFilters()"> Unresolved Only</label>
    <span class="counter" id="visibleCounter">Showing {len(rows)} of {len(rows)}</span>
  </div>
  <div class="table-wrap">
    <table id="evidenceTable">
      <thead>
        <tr>
          <th>ID</th>
          <th>Title / Difficulty</th>
          <th>Category</th>
          <th>Status</th>
          <th>Plaintext Flag</th>
          <th>SHA-256</th>
          <th>Run ID / Time UTC</th>
          <th>Solver / Models &amp; Tools</th>
          <th>Validator Response</th>
          <th>Execution Evidence / Workspace</th>
          <th>Notes</th>
        </tr>
      </thead>
      <tbody>
        {"".join(tr_parts)}
      </tbody>
    </table>
  </div>
<script>
function applyFilters() {{
  const q = (document.getElementById('searchInput').value || '').trim().toLowerCase();
  const st = document.getElementById('statusFilter').value;
  const cat = document.getElementById('categoryFilter').value;
  const diff = document.getElementById('difficultyFilter').value;
  const rid = document.getElementById('runFilter').value;
  const mod = document.getElementById('modelFilter').value;
  const onlyNew = document.getElementById('onlyNewFilter').checked;
  const onlyUnres = document.getElementById('onlyUnresolvedFilter').checked;
  const rows = document.querySelectorAll('#evidenceTable tbody tr');
  let shown = 0;
  rows.forEach(tr => {{
    const okSt = !st || tr.dataset.status === st;
    const okCat = !cat || tr.dataset.category === cat;
    const okDiff = !diff || tr.dataset.difficulty === diff;
    const okRun = !rid || tr.dataset.run === rid;
    const okMod = !mod || (tr.dataset.model || '').includes(mod);
    const okNew = !onlyNew || tr.dataset.new === '1';
    const okUnres = !onlyUnres || tr.dataset.status === 'UNRESOLVED';
    const okQ = !q || (tr.dataset.search || '').includes(q);
    const vis = okSt && okCat && okDiff && okRun && okMod && okNew && okUnres && okQ;
    tr.style.display = vis ? '' : 'none';
    if (vis) shown++;
  }});
  document.getElementById('visibleCounter').textContent = 'Showing ' + shown + ' of ' + rows.length;
}}
function copyFlag(btn) {{
  const val = btn.getAttribute('data-flag') || '';
  if (!val) return;
  if (navigator.clipboard && navigator.clipboard.writeText) {{
    navigator.clipboard.writeText(val).then(() => {{
      const prev = btn.textContent;
      btn.textContent = 'Copied';
      setTimeout(() => {{ btn.textContent = prev; }}, 1200);
    }}).catch(() => {{}});
  }}
}}
</script>
</body>
</html>
"""


def export_private_evidence(
    *,
    inventory_path: Path | None = None,
    benchmark_paths: Sequence[Path] = (),
    private_evidence_paths: Sequence[Path] = (),
    html_out: Path,
    csv_out: Path,
    also_copy_logs_dir: Path | None = None,
    baseline_json_path: Path | None = None,
    archive_run_id: str = "",
) -> dict[str, Any]:
    inv_data = _load_json(inventory_path)
    bench_list = [_load_json(p) for p in benchmark_paths if p and p.is_file()]
    priv_list = [_load_json(p) for p in private_evidence_paths if p and p.is_file()]

    base_ver_ids: set[str] = set()
    if baseline_json_path and baseline_json_path.is_file():
        bdata = _load_json(baseline_json_path) or {}
        for row in (bdata.get("challenges") or []):
            if isinstance(row, Mapping) and str(row.get("status") or "").upper() == "VERIFIED":
                base_ver_ids.add(str(row.get("challenge_id") or "").upper())

    rows = build_merged_rows(
        inventory_data=inv_data,
        benchmark_datasets=bench_list,
        private_evidence_datasets=priv_list,
    )
    csv_text = render_csv(rows)
    html_text = render_html(rows, baseline_verified_ids=base_ver_ids)

    _write_private_file_atomic(csv_out, csv_text)
    _write_private_file_atomic(html_out, html_text)

    copied_paths: list[str] = []
    if also_copy_logs_dir is not None:
        also_copy_logs_dir.mkdir(parents=True, exist_ok=True)
        for src in (html_out, csv_out):
            dst = also_copy_logs_dir / src.name
            if dst.resolve() != src.resolve():
                shutil.copyfile(src, dst)
                os.chmod(dst, 0o600)
                copied_paths.append(str(dst))

    vault_archived = ""
    if archive_run_id:
        from intelligence.enterprise_integration import EnterpriseEvidencePackVault

        vault = EnterpriseEvidencePackVault()
        vault_recs = [
            {
                "challenge_id": r["challenge_id"],
                "plaintext_flag": r["plaintext_flag"],
                "timestamp_utc": r["recovery_time_utc"],
                "specialist_attribution": r["solver_mode"] or "strix-ctf",
                "model_attribution": {"models_and_tools": r["models_and_tools"]},
                "execution_evidence": r["source_execution_evidence"],
                "independent_validator_result": r["validator_response"],
                "sha256_fingerprint": r["sha256_fingerprint"],
                "verification_classification": r["status"],
                "workspace_association": r["workspace_association"],
            }
            for r in rows
        ]
        manifest = vault.archive_run(
            run_id=archive_run_id,
            records=vault_recs,
            metadata={"total_rows": len(rows), "source_benchmarks": [p.name for p in benchmark_paths if p]},
        )
        vault_archived = str(manifest.get("run_id") or archive_run_id)

    counts = {st: sum(1 for r in rows if r["status"] == st) for st in STATUS_TAXONOMY}
    return {
        "total_rows": len(rows),
        "counts": counts,
        "html_out": str(html_out),
        "csv_out": str(csv_out),
        "copied_logs": copied_paths,
        "vault_archived_run_id": vault_archived,
    }


def main(argv: Sequence[str] | None = None) -> int:
    home = get_strix_home()
    ap = argparse.ArgumentParser(description="Export private 0600 HTML & CSV 263-challenge flag evidence reports.")
    ap.add_argument("--inventory", default="", help="Optional path to web263_challenge_inventory.json.")
    ap.add_argument("--benchmark-json", action="append", default=[], help="Public benchmark JSON path (repeatable).")
    ap.add_argument("--private-evidence", action="append", default=[], help="Opt-in private flag evidence JSON path (repeatable).")
    ap.add_argument("--baseline-json", default="", help="Optional baseline JSON to highlight Newly Verified results.")
    ap.add_argument("--archive-run-id", default="", help="Optional immutable run ID to archive in EnterpriseEvidencePackVault.")
    ap.add_argument("--html-out", default=str(home / "STRIX_CTF_263_FLAG_EVIDENCE_REPORT.html"))
    ap.add_argument("--csv-out", default=str(home / "STRIX_CTF_263_FLAG_EVIDENCE.csv"))
    ap.add_argument(
        "--also-copy-logs-dir",
        nargs="?",
        const=str(home / "logs"),
        default="",
        help="Optional directory to copy both HTML and CSV with chmod 0600 (defaults to $STRIX_CTF_HOME/logs if flag passed without value).",
    )
    args = ap.parse_args(argv)

    inv_p = Path(args.inventory).expanduser().resolve() if args.inventory else None
    bench_ps = [Path(p).expanduser().resolve() for p in args.benchmark_json if p]
    priv_ps = [Path(p).expanduser().resolve() for p in args.private_evidence if p]
    base_p = Path(args.baseline_json).expanduser().resolve() if args.baseline_json else None
    html_p = Path(args.html_out).expanduser().resolve()
    csv_p = Path(args.csv_out).expanduser().resolve()
    copy_dir = Path(args.also_copy_logs_dir).expanduser().resolve() if args.also_copy_logs_dir else None

    summary = export_private_evidence(
        inventory_path=inv_p,
        benchmark_paths=bench_ps,
        private_evidence_paths=priv_ps,
        html_out=html_p,
        csv_out=csv_p,
        also_copy_logs_dir=copy_dir,
        baseline_json_path=base_p,
        archive_run_id=str(args.archive_run_id or "").strip(),
    )
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
