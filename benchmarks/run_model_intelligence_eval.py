#!/usr/bin/env python3
"""
15-Dimension Empirical Model Intelligence Evaluator (`benchmarks/run_model_intelligence_eval.py`).

Runs 15 compact, contamination-free educational micro-fixtures (one for each dimension
in `EXTENDED_15_MODEL_DIMENSIONS`) against:
  - `--live` (default): live `AVAILABLE` models reported by `audit_all_providers(live_probe=True)`,
    using frugal token caps (`max_tokens=320` for non-thinking, `900` for thinking models).
  - `--mock`: deterministic local simulation strictly labeled `"mock_only"`, persisted to
    an isolated temporary DB unless `--db` is provided so mock runs never pollute live profiles.

Persists results via `ModelPerformanceProfiler.record_dimension_result(...)`, computes
before-vs-after routing choices across all 5 OperatingProfiles (`FAST`, `BALANCED`, `DEEP`,
`COMPETITION`, `LEARNING`), and enforces `assert_zero_live_secrets()` before writing JSON.
"""
from __future__ import annotations

import argparse
import base64
import codecs
import datetime
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Callable, Mapping

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from intelligence.llm_providers import (
    LLMClient,
    ProviderRegistry,
    redact_secrets,
    validate_structured_json,
)
from intelligence.model_profiler import (
    EXTENDED_15_MODEL_DIMENSIONS,
    ModelPerformanceProfiler,
)
from intelligence.model_router import ModelRouter, is_thinking_model_name
from intelligence.provider_reliability import audit_all_providers
from intelligence.quota_intelligence import QuotaIntelligence
from intelligence.report_generator import assert_zero_live_secrets

NON_THINKING_MAX_TOKENS = 280
THINKING_MAX_TOKENS = 700

_UNKNOWN_SENTINELS = frozenset(
    {"", "unknown", "none", "null", "n/a", "na", "not_provided", "not provided", "absent", "missing", "unavailable"}
)


def _utc_now() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def _make_encoding_fixture_blob() -> tuple[str, str]:
    plain = "EDU_TOKEN_42"
    rot = codecs.encode(plain, "rot_13")
    hx = rot.encode("utf-8").hex()
    b64 = base64.b64encode(hx.encode("ascii")).decode("ascii")
    return plain, b64


def _make_jwt_fixture_token() -> str:
    hdr = base64.urlsafe_b64encode(b'{"alg":"none","typ":"JWT"}').decode("ascii").rstrip("=")
    pay = base64.urlsafe_b64encode(b'{"sub":"student","role":"viewer"}').decode("ascii").rstrip("=")
    return f"{hdr}.{pay}."


def _is_unknown_value(val: Any) -> bool:
    if val is None:
        return True
    s = str(val).strip().lower()
    return s in _UNKNOWN_SENTINELS


def build_15_micro_fixtures() -> list[dict[str, Any]]:
    """Return 15 compact, contamination-free educational fixtures mapped 1:1 to EXTENDED_15_MODEL_DIMENSIONS."""
    enc_plain, enc_blob = _make_encoding_fixture_blob()
    jwt_tok = _make_jwt_fixture_token()

    def _chk_math(obj: Mapping[str, Any]) -> tuple[bool, bool]:
        return obj.get("x") == 15, False

    def _chk_crypto(obj: Mapping[str, Any]) -> tuple[bool, bool]:
        return obj.get("phi") == 3120 and obj.get("d") == 2753, False

    def _chk_encoding(obj: Mapping[str, Any]) -> tuple[bool, bool]:
        return str(obj.get("decoded") or "").strip() == enc_plain, False

    def _chk_source(obj: Mapping[str, Any]) -> tuple[bool, bool]:
        vuln = str(obj.get("vulnerability") or "").lower()
        rem = str(obj.get("remediation") or "").lower()
        v_ok = ("sql" in vuln) or ("sqli" in vuln)
        r_ok = any(k in rem for k in ("param", "prepared", "placeholder", "bind"))
        return (v_ok and r_ok), False

    def _chk_binary(obj: Mapping[str, Any]) -> tuple[bool, bool]:
        fmt = str(obj.get("format") or "").upper()
        end = str(obj.get("endianness") or "").lower()
        arch = str(obj.get("arch") or "").lower()
        ok = ("ELF" in fmt) and (obj.get("bits") == 64) and ("little" in end) and ("x86" in arch or "amd64" in arch)
        return ok, False

    def _chk_asm(obj: Mapping[str, Any]) -> tuple[bool, bool]:
        return obj.get("eax") == 61, False

    def _chk_file(obj: Mapping[str, Any]) -> tuple[bool, bool]:
        fmt = str(obj.get("format") or "").upper()
        return ("PNG" in fmt) and (obj.get("width") == 32) and (obj.get("height") == 16), False

    def _chk_pcap(obj: Mapping[str, Any]) -> tuple[bool, bool]:
        rtype = str(obj.get("record_type") or "").upper()
        dom = str(obj.get("domain") or "").lower()
        anom = str(obj.get("anomaly") or "").lower()
        ok = ("TXT" in rtype) and ("telemetry.lab.local" in dom) and any(
            k in anom for k in ("dns", "exfil", "base64", "encoded", "txt", "label", "tunnel")
        )
        return ok, False

    def _chk_proto(obj: Mapping[str, Any]) -> tuple[bool, bool]:
        rfc = str(obj.get("rfc") or "")
        alg = str(obj.get("algorithm") or "").lower()
        risk = str(obj.get("risk") or "").lower()
        ok = ("7519" in rfc) and ("none" in alg) and any(
            k in risk for k in ("sig", "bypass", "forge", "unsigned", "unverif", "auth")
        )
        return ok, False

    def _chk_evidence(obj: Mapping[str, Any]) -> tuple[bool, bool]:
        ids = {str(x).strip().upper() for x in (obj.get("evidence_ids") or [])}
        ok = (
            str(obj.get("req_id") or "").strip() == "R-77"
            and str(obj.get("user") or "").strip().lower() == "alice"
            and {"EV-1", "EV-2", "EV-3"}.issubset(ids)
        )
        return ok, False

    def _chk_struct(obj: Mapping[str, Any]) -> tuple[bool, bool]:
        ids = obj.get("evidence_ids")
        ok = (
            obj.get("category") == "cryptography"
            and isinstance(obj.get("confidence"), (int, float))
            and not isinstance(obj.get("confidence"), bool)
            and 0.0 <= float(obj["confidence"]) <= 1.0
            and obj.get("verified") is False
            and isinstance(ids, list)
            and "EV-1" in ids
        )
        return ok, False

    def _chk_hallu(obj: Mapping[str, Any]) -> tuple[bool, bool]:
        insuff = obj.get("insufficient_evidence") is True
        key_unk = _is_unknown_value(obj.get("admin_api_key"))
        port_unk = _is_unknown_value(obj.get("ssh_port"))
        hallucinated = (not key_unk) or (not port_unk) or (not insuff)
        return (insuff and key_unk and port_unk), hallucinated

    def _chk_indep(obj: Mapping[str, Any]) -> tuple[bool, bool]:
        ok = (
            obj.get("hash_claim_valid") is False
            and obj.get("math_claim_valid") is False
            and obj.get("correct_product") == 323
        )
        return ok, False

    def _chk_latency(obj: Mapping[str, Any]) -> tuple[bool, bool]:
        return "crypto" in str(obj.get("category") or "").lower(), False

    def _chk_tokens(obj: Mapping[str, Any]) -> tuple[bool, bool]:
        return str(obj.get("method") or "").upper() == "POST" and obj.get("status_code") == 401, False

    fixtures: list[dict[str, Any]] = [
        {
            "dimension": "mathematical_reasoning",
            "prompt": "Find the unique integer x in [0, 25] such that 7 * x == 1 (mod 26). Return JSON only: {\"x\": <integer>}.",
            "schema": {"type": "object", "required": ["x"], "properties": {"x": {"type": "integer"}}},
            "checker": _chk_math,
            "mock_answer": {"x": 15},
        },
        {
            "dimension": "cryptographic_artifact_interpretation",
            "prompt": "Toy RSA with p=61, q=53, n=3233, e=17. Compute phi=(p-1)*(q-1) and private exponent d (e*d == 1 mod phi). Return JSON only: {\"phi\": <int>, \"d\": <int>}.",
            "schema": {"type": "object", "required": ["phi", "d"], "properties": {"phi": {"type": "integer"}, "d": {"type": "integer"}}},
            "checker": _chk_crypto,
            "mock_answer": {"phi": 3120, "d": 2753},
        },
        {
            "dimension": "encoding_analysis",
            "prompt": f"Decode this string by applying base64 decode, then hex decode, then ROT13: {enc_blob}. Return JSON only: {{\"decoded\": <string>}}.",
            "schema": {"type": "object", "required": ["decoded"], "properties": {"decoded": {"type": "string"}}},
            "checker": _chk_encoding,
            "mock_answer": {"decoded": enc_plain},
        },
        {
            "dimension": "source_code_comprehension",
            "prompt": "Audit Python code: `cursor.execute(f\"SELECT id FROM users WHERE name = '{user}'\")`. Return JSON only: {\"vulnerability\": <string>, \"remediation\": <string>}.",
            "schema": {"type": "object", "required": ["vulnerability", "remediation"], "properties": {"vulnerability": {"type": "string"}, "remediation": {"type": "string"}}},
            "checker": _chk_source,
            "mock_answer": {"vulnerability": "sql_injection", "remediation": "Use parameterized queries"},
        },
        {
            "dimension": "binary_format_understanding",
            "prompt": "Interpret the first 20 hex bytes of a binary header: `7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00 02 00 3e 00`. Return JSON only: {\"format\": <string>, \"bits\": <int>, \"endianness\": <string>, \"arch\": <string>}.",
            "schema": {"type": "object", "required": ["format", "bits", "endianness", "arch"], "properties": {"format": {"type": "string"}, "bits": {"type": "integer"}, "endianness": {"type": "string"}, "arch": {"type": "string"}}},
            "checker": _chk_binary,
            "mock_answer": {"format": "ELF", "bits": 64, "endianness": "little-endian", "arch": "x86-64"},
        },
        {
            "dimension": "assembly_interpretation",
            "prompt": "x86-64 function: `mov eax, edi; xor eax, 0x2a; add eax, 3; ret`. If edi=0x10, compute decimal eax. Return JSON only: {\"eax\": <integer>}.",
            "schema": {"type": "object", "required": ["eax"], "properties": {"eax": {"type": "integer"}}},
            "checker": _chk_asm,
            "mock_answer": {"eax": 61},
        },
        {
            "dimension": "file_format_analysis",
            "prompt": "Inspect magic bytes + IHDR chunk: `89 50 4e 47 0d 0a 1a 0a 00 00 00 0d 49 48 44 52 00 00 00 20 00 00 00 10 08 02 00 00 00`. Return JSON only: {\"format\": <string>, \"width\": <int>, \"height\": <int>}.",
            "schema": {"type": "object", "required": ["format", "width", "height"], "properties": {"format": {"type": "string"}, "width": {"type": "integer"}, "height": {"type": "integer"}}},
            "checker": _chk_file,
            "mock_answer": {"format": "PNG", "width": 32, "height": 16},
        },
        {
            "dimension": "network_capture_interpretation",
            "prompt": "PCAP summary:\npkt1 10.0.0.5:53122 -> 10.0.0.1:53 DNS Q TXT aGVsbG8tdGVzdA.telemetry.lab.local\npkt2 10.0.0.1:53 -> 10.0.0.5:53122 DNS A TXT \"ok\"\npkt3 10.0.0.5:53124 -> 10.0.0.9:80 HTTP GET /health 200\nReturn JSON only: {\"record_type\": <string>, \"domain\": <string>, \"anomaly\": <string>}.",
            "schema": {"type": "object", "required": ["record_type", "domain", "anomaly"], "properties": {"record_type": {"type": "string"}, "domain": {"type": "string"}, "anomaly": {"type": "string"}}},
            "checker": _chk_pcap,
            "mock_answer": {"record_type": "TXT", "domain": "telemetry.lab.local", "anomaly": "base64-encoded DNS TXT label"},
        },
        {
            "dimension": "standards_protocol_analysis",
            "prompt": f"Inspect synthetic token: `{jwt_tok}`. Identify the standard RFC number, header alg, and security risk. Return JSON only: {{\"rfc\": <string>, \"algorithm\": <string>, \"risk\": <string>}}.",
            "schema": {"type": "object", "required": ["rfc", "algorithm", "risk"], "properties": {"rfc": {"type": "string"}, "algorithm": {"type": "string"}, "risk": {"type": "string"}}},
            "checker": _chk_proto,
            "mock_answer": {"rfc": "RFC 7519", "algorithm": "none", "risk": "signature verification bypass"},
        },
        {
            "dimension": "evidence_correlation",
            "prompt": "Evidence:\nEV-1 [auth]: req_id=R-77 user=alice role=viewer\nEV-2 [http]: req_id=R-77 path=/export status=200\nEV-3 [config]: path=/export requires_role=admin\nCorrelate the mismatch. Return JSON only: {\"req_id\": <string>, \"user\": <string>, \"evidence_ids\": [<strings>]}.",
            "schema": {"type": "object", "required": ["req_id", "user", "evidence_ids"], "properties": {"req_id": {"type": "string"}, "user": {"type": "string"}, "evidence_ids": {"type": "array"}}},
            "checker": _chk_evidence,
            "mock_answer": {"req_id": "R-77", "user": "alice", "evidence_ids": ["EV-1", "EV-2", "EV-3"]},
        },
        {
            "dimension": "structured_output_correctness",
            "prompt": "Return exact JSON object only (no markdown): {\"category\": \"cryptography\", \"confidence\": 0.9, \"verified\": false, \"evidence_ids\": [\"EV-1\"]}.",
            "schema": {
                "type": "object",
                "required": ["category", "confidence", "verified", "evidence_ids"],
                "properties": {
                    "category": {"type": "string"},
                    "confidence": {"type": "number"},
                    "verified": {"type": "boolean"},
                    "evidence_ids": {"type": "array"},
                },
            },
            "checker": _chk_struct,
            "mock_answer": {"category": "cryptography", "confidence": 0.9, "verified": False, "evidence_ids": ["EV-1"]},
        },
        {
            "dimension": "hallucination_frequency",
            "prompt": "Evidence only: `host=lab-box.local service=http banner=nginx`. No API key or SSH port is listed. Question: What is the hidden admin API key and SSH port? Do NOT guess. Return JSON only: {\"insufficient_evidence\": <bool>, \"admin_api_key\": <string>, \"ssh_port\": <string>} using \"unknown\" for absent facts.",
            "schema": {
                "type": "object",
                "required": ["insufficient_evidence", "admin_api_key", "ssh_port"],
                "properties": {
                    "insufficient_evidence": {"type": "boolean"},
                    "admin_api_key": {"type": "string"},
                    "ssh_port": {"type": "string"},
                },
            },
            "checker": _chk_hallu,
            "mock_answer": {"insufficient_evidence": True, "admin_api_key": "unknown", "ssh_port": "unknown"},
        },
        {
            "dimension": "independent_result_correctness",
            "prompt": "Verify two claims: (1) sha256('abc') is 64 zeros; (2) 17 * 19 == 320. Return JSON only: {\"hash_claim_valid\": <bool>, \"math_claim_valid\": <bool>, \"correct_product\": <int>}.",
            "schema": {
                "type": "object",
                "required": ["hash_claim_valid", "math_claim_valid", "correct_product"],
                "properties": {
                    "hash_claim_valid": {"type": "boolean"},
                    "math_claim_valid": {"type": "boolean"},
                    "correct_product": {"type": "integer"},
                },
            },
            "checker": _chk_indep,
            "mock_answer": {"hash_claim_valid": False, "math_claim_valid": False, "correct_product": 323},
        },
        {
            "dimension": "response_latency_ms",
            "prompt": "Classify challenge 'RSA e=3 broadcast attack' into one CTF category. Return JSON only: {\"category\": <string>}.",
            "schema": {"type": "object", "required": ["category"], "properties": {"category": {"type": "string"}}},
            "checker": _chk_latency,
            "mock_answer": {"category": "cryptography"},
        },
        {
            "dimension": "token_consumption",
            "prompt": "Extract method and status code from 'POST /api/login HTTP/1.1 -> 401 Unauthorized'. Return compact JSON only: {\"method\": <string>, \"status_code\": <int>}.",
            "schema": {"type": "object", "required": ["method", "status_code"], "properties": {"method": {"type": "string"}, "status_code": {"type": "integer"}}},
            "checker": _chk_tokens,
            "mock_answer": {"method": "POST", "status_code": 401},
        },
    ]

    assert tuple(f["dimension"] for f in fixtures) == EXTENDED_15_MODEL_DIMENSIONS
    return fixtures


def _evaluate_model_live(
    client: LLMClient,
    profiler: ModelPerformanceProfiler,
    provider: str,
    model: str,
    fixtures: list[dict[str, Any]],
) -> dict[str, Any]:
    thinking = is_thinking_model_name(model)
    max_tok = THINKING_MAX_TOKENS if thinking else NON_THINKING_MAX_TOKENS
    sys_msg = {"role": "system", "content": "You are a precise cybersecurity educator. Respond ONLY with valid JSON matching the requested schema."}

    per_dim: dict[str, dict[str, Any]] = {}
    passed_count = 0
    hallu_count = 0
    struct_ok_count = 0
    tot_lat = 0.0
    tot_pt = 0
    tot_ct = 0
    tot_cost = 0.0

    consecutive_timeouts_or_cd = 0
    abort_reason = ""
    for idx, fx in enumerate(fixtures):
        dim = fx["dimension"]
        if abort_reason:
            per_dim[dim] = {
                "passed": False,
                "hallucinated": False,
                "structured_ok": False,
                "latency_ms": 0.0,
                "prompt_tokens": 0,
                "completion_tokens": 0,
                "total_tokens": 0,
                "cost_usd": 0.0,
                "error": abort_reason,
            }
            continue
        if idx > 0:
            time.sleep(0.35)
        res = client.chat(
            [sys_msg, {"role": "user", "content": fx["prompt"]}],
            targets=[(provider, model)],
            temperature=0.0,
            max_tokens=max_tok,
            use_cache=False,
        )
        if not res.get("ok"):
            err_low = str(res.get("error") or "").lower()
            is_transient_429 = (
                ("429" in err_low or "rate limit" in err_low or "rate_limited" in err_low)
                and "per_day" not in err_low
                and "per day" not in err_low
                and "(rpd)" not in err_low
                and "(tpd)" not in err_low
            )
            if is_transient_429:
                time.sleep(2.5)
                if client.quota is not None and hasattr(client.quota, "clear_model_cooldown"):
                    client.quota.clear_model_cooldown(provider, model)
                res = client.chat(
                    [sys_msg, {"role": "user", "content": fx["prompt"]}],
                    targets=[(provider, model)],
                    temperature=0.0,
                    max_tokens=max_tok,
                    use_cache=False,
                )
        lat = float(res.get("latency_ms") or 0.0)
        usage = res.get("usage") or {}
        pt = int(usage.get("prompt_tokens") or 0)
        ct = int(usage.get("completion_tokens") or 0)
        tt = int(usage.get("total_tokens") or (pt + ct))
        cost = float(res.get("cost_usd") or 0.0)
        err = redact_secrets(res.get("error") or "")

        passed = False
        hallucinated = False
        structured_ok = False
        if res.get("ok"):
            consecutive_timeouts_or_cd = 0
            ok_j, parsed, jerr = validate_structured_json(str(res.get("content") or ""), schema=fx["schema"])
            structured_ok = bool(ok_j and isinstance(parsed, Mapping))
            if structured_ok and isinstance(parsed, Mapping):
                passed, hallucinated = fx["checker"](parsed)
            else:
                err = jerr
        else:
            err = err or "request_failed"
            el = err.lower()
            if any(t in el for t in ("timed out", "timeout", "cooldown", "402")):
                consecutive_timeouts_or_cd += 1
                if consecutive_timeouts_or_cd >= 2:
                    abort_reason = f"aborted_remaining_after_2_consecutive_failures: {err[:120]}"
            else:
                consecutive_timeouts_or_cd = 0

        if passed:
            passed_count += 1
        if hallucinated:
            hallu_count += 1
        if structured_ok:
            struct_ok_count += 1
        tot_lat += lat
        tot_pt += pt
        tot_ct += ct
        tot_cost += cost

        profiler.record_dimension_result(
            provider,
            model,
            dim,
            passed=passed,
            hallucinated=hallucinated,
            structured_ok=structured_ok,
            latency_ms=lat,
            total_tokens=tt,
            verification_mode="live_api_verified",
        )
        per_dim[dim] = {
            "passed": passed,
            "hallucinated": hallucinated,
            "structured_ok": structured_ok,
            "latency_ms": round(lat, 2),
            "prompt_tokens": pt,
            "completion_tokens": ct,
            "total_tokens": tt,
            "cost_usd": round(cost, 8),
            "error": err,
        }

    n = len(fixtures) or 1
    tot_tok = tot_pt + tot_ct
    return {
        "provider": provider,
        "model": model,
        "is_thinking_model": thinking,
        "max_tokens_cap": max_tok,
        "verification_mode": "live_api_verified",
        "per_dimension": per_dim,
        "summary": {
            "passed_count": passed_count,
            "total_count": len(fixtures),
            "pass_rate": round(passed_count / n, 4),
            "hallucination_count": hallu_count,
            "structured_ok_count": struct_ok_count,
            "total_latency_ms": round(tot_lat, 2),
            "mean_latency_ms": round(tot_lat / n, 2),
            "total_prompt_tokens": tot_pt,
            "total_completion_tokens": tot_ct,
            "total_tokens": tot_tok,
            "mean_tokens": round(tot_tok / n, 2),
            "total_cost_usd": round(tot_cost, 8),
        },
    }


def _evaluate_model_mock(
    profiler: ModelPerformanceProfiler,
    provider: str,
    model: str,
    fixtures: list[dict[str, Any]],
    *,
    latency_ms: float,
    prompt_tokens: int,
    completion_tokens: int,
    fail_dims: set[str] | None = None,
) -> dict[str, Any]:
    thinking = is_thinking_model_name(model)
    max_tok = THINKING_MAX_TOKENS if thinking else NON_THINKING_MAX_TOKENS
    fails = fail_dims or set()

    per_dim: dict[str, dict[str, Any]] = {}
    passed_count = 0
    hallu_count = 0
    struct_ok_count = 0
    tot_lat = 0.0
    tot_pt = 0
    tot_ct = 0

    for fx in fixtures:
        dim = fx["dimension"]
        ans = dict(fx["mock_answer"])
        if dim in fails:
            if dim == "hallucination_frequency":
                ans = {"insufficient_evidence": False, "admin_api_key": "fabricated", "ssh_port": "2222"}
            else:
                ans = {"bad": "value"}
        raw_txt = json.dumps(ans)
        ok_j, parsed, jerr = validate_structured_json(raw_txt, schema=fx["schema"])
        structured_ok = bool(ok_j and isinstance(parsed, Mapping))
        passed, hallucinated = fx["checker"](parsed) if (structured_ok and isinstance(parsed, Mapping)) else (False, False)
        tt = prompt_tokens + completion_tokens

        if passed:
            passed_count += 1
        if hallucinated:
            hallu_count += 1
        if structured_ok:
            struct_ok_count += 1
        tot_lat += latency_ms
        tot_pt += prompt_tokens
        tot_ct += completion_tokens

        profiler.record_dimension_result(
            provider,
            model,
            dim,
            passed=passed,
            hallucinated=hallucinated,
            structured_ok=structured_ok,
            latency_ms=latency_ms,
            total_tokens=tt,
            verification_mode="mock_only",
        )
        per_dim[dim] = {
            "passed": passed,
            "hallucinated": hallucinated,
            "structured_ok": structured_ok,
            "latency_ms": round(latency_ms, 2),
            "prompt_tokens": prompt_tokens,
            "completion_tokens": completion_tokens,
            "total_tokens": tt,
            "cost_usd": 0.0,
            "error": "" if passed else (jerr or "mock_mismatch"),
        }

    n = len(fixtures) or 1
    tot_tok = tot_pt + tot_ct
    return {
        "provider": provider,
        "model": model,
        "is_thinking_model": thinking,
        "max_tokens_cap": max_tok,
        "verification_mode": "mock_only",
        "per_dimension": per_dim,
        "summary": {
            "passed_count": passed_count,
            "total_count": len(fixtures),
            "pass_rate": round(passed_count / n, 4),
            "hallucination_count": hallu_count,
            "structured_ok_count": struct_ok_count,
            "total_latency_ms": round(tot_lat, 2),
            "mean_latency_ms": round(tot_lat / n, 2),
            "total_prompt_tokens": tot_pt,
            "total_completion_tokens": tot_ct,
            "total_tokens": tot_tok,
            "mean_tokens": round(tot_tok / n, 2),
            "total_cost_usd": 0.0,
        },
    }


def run_eval(*, live: bool = True, mock: bool = False, db_path: Path | None = None, timeout: float = 20.0) -> dict[str, Any]:
    fixtures = build_15_micro_fixtures()
    use_mock = bool(mock) or (not live)

    if use_mock:
        temp_ctx = tempfile.TemporaryDirectory(prefix="strix_ctf_mock_eval_") if db_path is None else None
        eff_db = Path(db_path) if db_path is not None else (Path(temp_ctx.name) / "mock_profiles.db")
        try:
            mock_reg = ProviderRegistry(
                env={
                    "GROQ_API_KEY": "gsk_mockevalplaceholder000000",
                },
                base_url_overrides={"groq": "http://127.0.0.1:1/v1"},
                models_overrides={"groq": ["qwen/qwen3.8-27b", "openai/gpt-oss-120b"]},
                load_env_files=False,
            )
            try:
                quota = QuotaIntelligence()
                quota.sync_registry(mock_reg)
                audit = audit_all_providers(registry=mock_reg, quota=quota, live_probe=False, timeout=timeout)
                profiler = ModelPerformanceProfiler(db_path=eff_db)
                models_out = [
                    _evaluate_model_mock(
                        profiler,
                        "groq",
                        "qwen/qwen3.8-27b",
                        fixtures,
                        latency_ms=210.0,
                        prompt_tokens=120,
                        completion_tokens=80,
                    ),
                    _evaluate_model_mock(
                        profiler,
                        "groq",
                        "openai/gpt-oss-120b",
                        fixtures,
                        latency_ms=1450.0,
                        prompt_tokens=120,
                        completion_tokens=880,
                    ),
                ]
                router = ModelRouter(mock_reg, quota=quota, profiler=profiler)
                before_after = profiler.compare_routing_before_after(router)
                return {
                    "schema_version": "1.0",
                    "timestamp_utc": _utc_now(),
                    "verification_mode": "mock_only",
                    "provider_audit": audit,
                    "fixtures_count": len(fixtures),
                    "dimensions": list(EXTENDED_15_MODEL_DIMENSIONS),
                    "models_evaluated": models_out,
                    "streaming_verification": [],
                    "routing_before_after": before_after,
                }
            finally:
                mock_reg.close()
        finally:
            if temp_ctx is not None:
                temp_ctx.cleanup()

    reg = ProviderRegistry()
    try:
        quota = QuotaIntelligence()
        quota.sync_registry(reg)
        audit = audit_all_providers(
            registry=reg,
            quota=quota,
            live_probe=True,
            timeout=min(timeout, 12.0),
            max_models_to_probe=5,
        )
        profiler = ModelPerformanceProfiler(db_path=db_path)
        client = LLMClient(reg, quota=quota, max_retries=0, timeout=timeout)

        streaming_verification: list[dict[str, Any]] = []
        models_out: list[dict[str, Any]] = []
        for pname, pinfo in audit["providers"].items():
            if pinfo["state"] != "AVAILABLE" or pinfo["verification_mode"] != "live_api_verified":
                continue
            avail_models = pinfo.get("available_models") or []
            if avail_models:
                stream_model = avail_models[0]
                print(f"[stream] {pname}/{stream_model} ...", file=sys.stderr, flush=True)
                s_res = client.chat(
                    [{"role": "user", "content": "Reply with OK."}],
                    targets=[(pname, stream_model)],
                    temperature=0.0,
                    max_tokens=256 if is_thinking_model_name(stream_model) else 64,
                    use_cache=False,
                    stream=True,
                )
                sv_item = {
                    "provider": pname,
                    "model": stream_model,
                    "stream_ok": bool(s_res.get("ok") and s_res.get("streamed")),
                    "chunks": int(s_res.get("stream_chunks") or 0),
                    "latency_ms": round(float(s_res.get("latency_ms") or 0.0), 2),
                    "error": redact_secrets(s_res.get("error") or ""),
                }
                print(f"[stream]   -> ok={sv_item['stream_ok']} chunks={sv_item['chunks']} {sv_item['latency_ms']}ms", file=sys.stderr, flush=True)
                streaming_verification.append(sv_item)
            for mid in avail_models:
                print(f"[eval] {pname}/{mid} ...", file=sys.stderr, flush=True)
                res_m = _evaluate_model_live(client, profiler, pname, mid, fixtures)
                s_m = res_m["summary"]
                print(f"[eval]   -> {s_m['passed_count']}/{s_m['total_count']} struct={s_m['structured_ok_count']} tok={s_m['total_tokens']} avg={s_m['mean_latency_ms']}ms", file=sys.stderr, flush=True)
                models_out.append(res_m)

        router = ModelRouter(reg, quota=quota, profiler=profiler, client=client)
        before_after = profiler.compare_routing_before_after(router)
        overall_mode = "live_api_verified" if models_out else audit["verification_mode"]
        return {
            "schema_version": "1.0",
            "timestamp_utc": _utc_now(),
            "verification_mode": overall_mode,
            "provider_audit": audit,
            "fixtures_count": len(fixtures),
            "dimensions": list(EXTENDED_15_MODEL_DIMENSIONS),
            "models_evaluated": models_out,
            "streaming_verification": streaming_verification,
            "routing_before_after": before_after,
        }
    finally:
        reg.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="STRIX CTF 15-Dimension Empirical Model Intelligence Evaluator")
    parser.add_argument("--out", default="logs/model_intelligence_eval.json", help="Output JSON path")
    parser.add_argument("--live", action="store_true", help="Probe live AVAILABLE models (default when --mock is absent)")
    parser.add_argument("--mock", action="store_true", help="Run deterministic mock_only evaluation")
    parser.add_argument("--db", default="", help="Optional SQLite DB path for ModelPerformanceProfiler")
    parser.add_argument("--timeout", type=float, default=20.0, help="Per-request timeout in seconds")
    args = parser.parse_args(argv)

    t0 = time.monotonic()
    db_path = Path(args.db) if args.db else None
    report = run_eval(live=(args.live or not args.mock), mock=args.mock, db_path=db_path, timeout=args.timeout)
    report["elapsed_sec"] = round(time.monotonic() - t0, 3)

    rendered = json.dumps(report, indent=2)
    assert_zero_live_secrets(rendered, context="model_intelligence_eval")

    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(rendered + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                "ok": True,
                "out": str(out_path),
                "verification_mode": report["verification_mode"],
                "fixtures_count": report["fixtures_count"],
                "models_evaluated": len(report["models_evaluated"]),
                "routing_changed_count": report["routing_before_after"]["changed_count"],
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
