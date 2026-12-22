#!/usr/bin/env python3
"""
Unified CTF Brain — central orchestration facade uniting all intelligence layers.

Coordinates the 240-specialist registry, dynamic 5–9 specialist team builder,
dependency-aware DAG planner/scheduler, hypothesis & contradiction engines,
cross-artifact evidence correlator, prompt-injection firewall, and 11-step
reasoning coordinator. Pure Python stdlib; fully offline-capable.
"""
from __future__ import annotations

import binascii
import hashlib
import json
import math
import re
import threading
from dataclasses import dataclass, field
from typing import Any, Mapping, Sequence

from intelligence.context_manager import (
    ContextManager,
    detect_injection_attempts,
    sanitize_untrusted_challenge_text,
)
from intelligence.contradiction_engine import ContradictionEngine
from intelligence.contracts import (
    EvidenceRecord,
    OperatingProfile,
    VerificationVerdict,
)
from intelligence.evidence_correlator import EvidenceCorrelator
from intelligence.hypothesis_engine import HypothesisEngine
from intelligence.llm_reasoner import (
    _strip_private_thought_traces,
    verify_crt_solution,
    verify_modular_congruence,
    verify_rsa_relation,
)
from intelligence.reasoning_coordinator import ReasoningCoordinator, ReasoningTrace
from intelligence.specialist_registry_236 import CTFSpecialistRegistry, build_default_registry
from intelligence.task_planner import CTFTaskPlanner
from intelligence.task_scheduler import CTFTaskScheduler, TaskHandler
from intelligence.team_builder import DynamicTeamSelector, SpecialistTeam

_COT_STRIP_KEYS: frozenset[str] = frozenset(
    {"reasoning_content", "chain_of_thought", "thought_trace", "thinking"}
)

_SMALL_PRIMES: tuple[int, ...] = (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37)
_MR_BASES: tuple[int, ...] = (
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37,
    41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89,
)

# 11 required source-code & protocol risk pattern families
_SOURCE_RISK_PATTERNS: tuple[dict[str, Any], ...] = (
    {
        "pattern_id": "sql_injection",
        "label": "SQL Injection / Unparameterized Query",
        "standard_ref": "CWE-89",
        "protocol_hint": "SQL",
        "regex": re.compile(
            r"(?i)(?:cursor\.execute\s*\(\s*f[\"']|execute\s*\([^)]*(?:%s|\+|format\s*\()[^)]*(?:select|insert|update|delete)"
            r"|\bselect\b[^\n;]{0,80}(?:\+|\.format\s*\(|f[\"']|\{\s*[a-z_]\w*\s*\})|\bunion\s+select\b|\bsqli\b)"
        ),
        "defensive_fix": "Use parameterized prepared statements for values and allowlists for identifiers.",
    },
    {
        "pattern_id": "ssti",
        "label": "Server-Side Template Injection",
        "standard_ref": "CWE-1336",
        "protocol_hint": "HTTP/1.1",
        "regex": re.compile(
            r"(?i)(?:render_template_string\s*\(|Template\s*\(\s*(?:f[\"']|[^\n)]{0,40}\+)|jinja2\.\w+|freemarker|twig|\bssti\b|\{\{[^}]{1,40}\}\})"
        ),
        "defensive_fix": "Never concatenate untrusted input into template source; pass data strictly via template context with auto-escaping.",
    },
    {
        "pattern_id": "jwt",
        "label": "JWT Verification / Algorithm Risk",
        "standard_ref": "RFC-7519 / CWE-347",
        "protocol_hint": "JWT",
        "regex": re.compile(
            r"(?i)(?:verify_signature\s*[\"'=:]+\s*false|alg(?:orithm)?\s*[\"'=:]+\s*[\"']none[\"']|jwt\.decode\s*\("
            r"|\bjku\b|\bx5u\b|\bjkws?\b|\bhs256\b|\brs256\b|\bjwt\b)"
        ),
        "defensive_fix": "Pin allowed algorithms explicitly, reject 'none', verify iss/aud/exp, and restrict key locators.",
    },
    {
        "pattern_id": "graphql",
        "label": "GraphQL Introspection / Resolver Auth Risk",
        "standard_ref": "GraphQL-Oct2021 / OWASP-API4",
        "protocol_hint": "GraphQL",
        "regex": re.compile(
            r"(?i)(?:\b__schema\b|\b__type\b|\bgraphql\b|\bintrospection\b|\bmutation\b|\bresolver\b|\bapollo\b)"
        ),
        "defensive_fix": "Enforce resolver-level authorization, disable prod introspection if unneeded, and bound query depth/cost.",
    },
    {
        "pattern_id": "oauth",
        "label": "OAuth2 / OIDC Redirect or PKCE Risk",
        "standard_ref": "RFC-6749 / RFC-9700 / CWE-601",
        "protocol_hint": "OAuth",
        "regex": re.compile(
            r"(?i)(?:\bredirect_uri\b|\bcode_challenge\b|\bpkce\b|\boauth2?\b|\boidc\b|\bauthorization_code\b|\bresponse_type\s*=)"
        ),
        "defensive_fix": "Enforce exact redirect_uri matching, session-bound CSRF state, S256 PKCE, and rotating refresh tokens.",
    },
    {
        "pattern_id": "web_cache",
        "label": "Web Cache Poisoning / Deception Risk",
        "standard_ref": "RFC-9111 / CWE-525",
        "protocol_hint": "HTTP/1.1",
        "regex": re.compile(
            r"(?i)(?:\bx-cache\b|\bcache-control\b|\bsurrogate-control\b|\bx-forwarded-host\b|\bvary\s*:|\bcache\s+(?:poison|deception|key)\b|\bpublic,\s*max-age)"
        ),
        "defensive_fix": "Emit Cache-Control: private, no-store on authenticated dynamic routes and key caches on all content-affecting headers.",
    },
    {
        "pattern_id": "websocket",
        "label": "WebSocket Origin / Per-Message Auth Risk",
        "standard_ref": "RFC-6455 / CWE-346",
        "protocol_hint": "WebSocket",
        "regex": re.compile(
            r"(?i)(?:\bwebsocket\b|\bsec-websocket-key\b|\bupgrade\s*:\s*websocket\b|\bwss?://|\bonmessage\b|\bgraphql-ws\b)"
        ),
        "defensive_fix": "Use wss://, strictly validate Origin on HTTP 101 handshake, and authorize every message.",
    },
    {
        "pattern_id": "crlf",
        "label": "CRLF / HTTP Header Injection Risk",
        "standard_ref": "CWE-113",
        "protocol_hint": "HTTP/1.1",
        "regex": re.compile(
            r"(?i)(?:\bcrlf\b|\\r\\n|%0d%0a|response\.headers\[[^\]]+\]\s*=|set-cookie[^\n]{0,40}\+|response\s+splitting)"
        ),
        "defensive_fix": "Reject CR/LF bytes in headers and redirect targets; use framework header APIs that enforce RFC 9110.",
    },
    {
        "pattern_id": "csv_injection",
        "label": "CSV Formula Injection Risk",
        "standard_ref": "CWE-1236",
        "protocol_hint": "CSV",
        "regex": re.compile(
            r"(?i)(?:\bcsv\.writer\b|\btext/csv\b|\bcsv\s+injection\b|\bformula\s+injection\b|=\s*(?:cmd|dde|hyperlink|sum)\s*\(|writerow\s*\()"
        ),
        "defensive_fix": "Prefix leading =, +, -, @, tab, or CR characters before CSV export or use safe typed spreadsheet exports.",
    },
    {
        "pattern_id": "redos",
        "label": "Regular Expression Denial of Service (ReDoS)",
        "standard_ref": "CWE-1333",
        "protocol_hint": "Regex",
        "regex": re.compile(
            r"(?i)(?:\bredos\b|\bcatastrophic\s+backtracking\b|\([a-z0-9\\.\[\]-]+[\+\*]\)\s*[\+\*]|re\.compile\s*\([^)]*\([^\)]*[\+\*][^\)]*\)[\+\*])"
        ),
        "defensive_fix": "Eliminate nested quantifiers, use linear-time regex engines (RE2), and bound input length/timeouts.",
    },
    {
        "pattern_id": "svg_xxe",
        "label": "SVG Active Content / XML Entity (XXE) Risk",
        "standard_ref": "CWE-79 / CWE-611",
        "protocol_hint": "SVG/XML",
        "regex": re.compile(
            r"(?i)(?:<svg\b|image/svg\+xml|<!doctype\b|<!entity\b|\bxxe\b|\bxml\.etree\b|\blxml\b|\bresolve_entities\s*=\s*true|\bforeignobject\b)"
        ),
        "defensive_fix": "Disable DTDs and external entities (defusedxml), sanitize SVGs with allowlists, and serve with Content-Disposition: attachment + nosniff.",
    },
)


def _is_probable_prime(n: int) -> bool:
    """Fast deterministic-for-64b / strong Miller-Rabin primality test in pure Python."""
    if n < 2:
        return False
    for p in _SMALL_PRIMES:
        if n == p:
            return True
        if n % p == 0:
            return False
    d = n - 1
    s = 0
    while (d & 1) == 0:
        d >>= 1
        s += 1
    for a in _MR_BASES:
        if a >= n:
            continue
        x = pow(a, d, n)
        if x == 1 or x == n - 1:
            continue
        for _ in range(s - 1):
            x = (x * x) % n
            if x == n - 1:
                break
        else:
            return False
    return True


def _parse_int_value(val: Any, *, is_hex: bool = False) -> int:
    if isinstance(val, bool):
        raise ValueError("boolean is not a valid integer parameter")
    if isinstance(val, int):
        return val
    s = str(val).strip()
    if not s:
        raise ValueError("empty integer value")
    if is_hex or s.lower().startswith(("0x", "-0x")):
        return int(s, 16)
    if re.fullmatch(r"-?\d+", s):
        return int(s, 10)
    if re.fullmatch(r"[0-9a-fA-F]+", s):
        return int(s, 16)
    raise ValueError(f"cannot parse integer value: {s[:32]!r}")


def _extract_sig_hash(sig: Mapping[str, Any], q: int, hash_alg: str = "sha256") -> int:
    for hk in ("z", "h", "hash", "digest"):
        if hk in sig and sig[hk] is not None:
            return _parse_int_value(sig[hk], is_hex=False) % q
    for hk in ("z_hex", "h_hex", "hash_hex", "digest_hex"):
        if hk in sig and sig[hk] is not None:
            return _parse_int_value(sig[hk], is_hex=True) % q
    for mk in ("msg", "message", "m"):
        if mk in sig and sig[mk] is not None:
            raw = sig[mk]
            b = raw if isinstance(raw, (bytes, bytearray)) else str(raw).encode("utf-8")
            alg = str(sig.get("hash_alg") or hash_alg or "sha256").lower()
            if alg not in ("sha1", "sha256", "sha384", "sha512"):
                raise ValueError(f"unsupported hash_alg: {alg}")
            digest = hashlib.new(alg, bytes(b)).digest()
            return int.from_bytes(digest, "big") % q
    raise ValueError("ECDSA signature requires z/h/hash or msg/message")


def verify_ecdsa_nonce_reuse(spec: Mapping[str, Any]) -> dict[str, Any]:
    """
    Deterministically recover ECDSA nonce `k` and private scalar `x` mod `q` when two
    signatures `(msg|h, r, s)` share the same `r`, with strict negative controls.
    """
    checks: dict[str, bool] = {}
    q_raw = spec.get("q", spec.get("order", spec.get("group_order", spec.get("n"))))
    if q_raw is None:
        return {"valid": False, "checks": checks, "error": "missing prime subgroup order q"}
    try:
        q = _parse_int_value(q_raw)
    except (TypeError, ValueError) as exc:
        return {"valid": False, "checks": checks, "error": f"invalid q: {exc}"}

    checks["q_gt_2"] = q > 2
    if not checks["q_gt_2"]:
        return {"valid": False, "checks": checks, "error": "modulus q must be > 2"}
    checks["q_prime"] = _is_probable_prime(q)
    if not checks["q_prime"]:
        return {"valid": False, "checks": checks, "error": "modulus q is composite (tampered or invalid curve order)"}

    hash_alg = str(spec.get("hash_alg") or "sha256").lower()
    try:
        if isinstance(spec.get("signatures"), Sequence) and len(spec["signatures"]) >= 2:
            s1_d, s2_d = spec["signatures"][0], spec["signatures"][1]
        elif isinstance(spec.get("sig1"), Mapping) and isinstance(spec.get("sig2"), Mapping):
            s1_d, s2_d = spec["sig1"], spec["sig2"]
        else:
            r_common = spec.get("r", spec.get("r1"))
            s1_d = {
                "r": r_common,
                "s": spec["s1"],
                **{k: spec[k] for k in ("z1", "h1", "msg1", "message1", "hash1", "h1_hex", "z1_hex") if k in spec},
            }
            if "z1" in s1_d:
                s1_d["z"] = s1_d.pop("z1")
            if "h1" in s1_d:
                s1_d["h"] = s1_d.pop("h1")
            if "hash1" in s1_d:
                s1_d["hash"] = s1_d.pop("hash1")
            if "h1_hex" in s1_d:
                s1_d["h_hex"] = s1_d.pop("h1_hex")
            if "z1_hex" in s1_d:
                s1_d["z_hex"] = s1_d.pop("z1_hex")
            if "msg1" in s1_d:
                s1_d["msg"] = s1_d.pop("msg1")
            if "message1" in s1_d:
                s1_d["message"] = s1_d.pop("message1")

            s2_d = {
                "r": spec.get("r2", r_common),
                "s": spec["s2"],
                **{k: spec[k] for k in ("z2", "h2", "msg2", "message2", "hash2", "h2_hex", "z2_hex") if k in spec},
            }
            if "z2" in s2_d:
                s2_d["z"] = s2_d.pop("z2")
            if "h2" in s2_d:
                s2_d["h"] = s2_d.pop("h2")
            if "hash2" in s2_d:
                s2_d["hash"] = s2_d.pop("hash2")
            if "h2_hex" in s2_d:
                s2_d["h_hex"] = s2_d.pop("h2_hex")
            if "z2_hex" in s2_d:
                s2_d["z_hex"] = s2_d.pop("z2_hex")
            if "msg2" in s2_d:
                s2_d["msg"] = s2_d.pop("msg2")
            if "message2" in s2_d:
                s2_d["message"] = s2_d.pop("message2")

        r1 = _parse_int_value(s1_d["r"])
        r2 = _parse_int_value(s2_d.get("r", r1))
        s1 = _parse_int_value(s1_d["s"])
        s2 = _parse_int_value(s2_d["s"])
        z1 = _extract_sig_hash(s1_d, q, hash_alg=hash_alg)
        z2 = _extract_sig_hash(s2_d, q, hash_alg=hash_alg)
    except (KeyError, TypeError, ValueError) as exc:
        return {"valid": False, "checks": checks, "error": str(exc)[:140]}

    checks["shared_r"] = (r1 == r2)
    if not checks["shared_r"]:
        return {"valid": False, "checks": checks, "error": "signatures do not share the same r value"}
    r = r1
    checks["params_in_range"] = (1 <= r < q) and (1 <= s1 < q) and (1 <= s2 < q)
    if not checks["params_in_range"]:
        return {"valid": False, "checks": checks, "error": "r, s1, or s2 outside valid range [1, q-1]"}

    ds = (s1 - s2) % q
    checks["distinct_s"] = (ds != 0)
    if not checks["distinct_s"]:
        return {"valid": False, "checks": checks, "error": "s1 == s2 mod q; cannot solve for nonce k"}

    checks["invertible_denominators"] = (math.gcd(ds, q) == 1 and math.gcd(r, q) == 1)
    if not checks["invertible_denominators"]:
        return {"valid": False, "checks": checks, "error": "denominator not invertible mod q"}

    k = ((z1 - z2) * pow(ds, -1, q)) % q
    checks["nonce_nonzero"] = (1 <= k < q and math.gcd(k, q) == 1)
    if not checks["nonce_nonzero"]:
        return {"valid": False, "checks": checks, "error": "recovered nonce k is zero or not invertible mod q"}

    x = ((s1 * k - z1) * pow(r, -1, q)) % q
    checks["key_nonzero"] = (1 <= x < q)
    if not checks["key_nonzero"]:
        return {"valid": False, "checks": checks, "error": "recovered private key x is zero mod q"}

    k_inv = pow(k, -1, q)
    checks["sig1_reverify"] = ((k_inv * (z1 + r * x)) % q) == s1
    checks["sig2_reverify"] = ((k_inv * (z2 + r * x)) % q) == s2

    if "expected_k" in spec and spec["expected_k"] is not None:
        exp_k = _parse_int_value(spec["expected_k"]) % q
        checks["expected_k_match"] = (k == exp_k)
    if "expected_x" in spec and spec["expected_x"] is not None:
        exp_x = _parse_int_value(spec["expected_x"]) % q
        checks["expected_x_match"] = (x == exp_x)

    valid = all(checks.values())
    return {
        "valid": valid,
        "q": q,
        "r": r,
        "z1": z1,
        "z2": z2,
        "k": k,
        "x": x,
        "k_hex": hex(k),
        "x_hex": hex(x),
        "checks": checks,
        **({"error": "failed algebraic verification check"} if not valid else {}),
    }


def _to_bytes_field(spec: Mapping[str, Any], hex_keys: tuple[str, ...], raw_keys: tuple[str, ...]) -> bytes | None:
    for hk in hex_keys:
        if hk in spec and spec[hk] is not None:
            raw = str(spec[hk]).strip()
            clean = re.sub(r"[\s:,\-_]+", "", raw.lower().removeprefix("0x"))
            return binascii.unhexlify(clean)
    for rk in raw_keys:
        if rk in spec and spec[rk] is not None:
            val = spec[rk]
            if isinstance(val, (bytes, bytearray)):
                return bytes(val)
            return str(val).encode("utf-8")
    return None


def _detect_repeating_period(data: bytes) -> int | None:
    n = len(data)
    if n < 2:
        return None
    for period in range(1, (n // 2) + 1):
        if all(data[i] == data[i % period] for i in range(n)):
            return period
    return None


def recover_xor_keystream(spec: Mapping[str, Any]) -> dict[str, Any]:
    """
    Known-plaintext XOR keystream recovery supporting two-time-pad stream decryption
    and optional repeating-key period validation.
    """
    checks: dict[str, bool] = {}
    try:
        known_pt = _to_bytes_field(
            spec,
            ("known_plaintext_hex", "plaintext_hex", "crib_hex"),
            ("known_plaintext", "plaintext", "crib"),
        )
        known_ct = _to_bytes_field(
            spec,
            ("known_ciphertext_hex", "ciphertext_hex", "ct1_hex", "ct_hex"),
            ("known_ciphertext", "ciphertext", "ct1"),
        )
        target_ct = _to_bytes_field(
            spec,
            ("target_ciphertext_hex", "ct2_hex", "ciphertext2_hex"),
            ("target_ciphertext", "ct2", "ciphertext2"),
        )
    except (binascii.Error, ValueError) as exc:
        return {"valid": False, "checks": checks, "error": f"invalid hex/bytes input: {exc}"}

    if not known_pt or not known_ct:
        return {"valid": False, "checks": checks, "error": "known_plaintext and known_ciphertext are required"}
    checks["pt_fits_ct"] = len(known_pt) <= len(known_ct)
    if not checks["pt_fits_ct"]:
        return {"valid": False, "checks": checks, "error": "known_plaintext exceeds known_ciphertext length"}

    keystream = bytes(p ^ c for p, c in zip(known_pt, known_ct))
    checks["known_roundtrip"] = bytes(c ^ k for c, k in zip(known_ct, keystream)) == known_pt

    repeating_period: int | None = None
    explicit_len = spec.get("key_length")
    if explicit_len is not None:
        kl = int(explicit_len)
        checks["valid_key_length"] = 1 <= kl <= len(keystream)
        if checks["valid_key_length"]:
            checks["periodic_key_consistent"] = all(
                keystream[i] == keystream[i % kl] for i in range(len(keystream))
            )
            if checks["periodic_key_consistent"]:
                repeating_period = kl
    elif spec.get("repeating_key"):
        repeating_period = _detect_repeating_period(keystream)

    if "expected_key_hex" in spec and spec["expected_key_hex"] is not None:
        exp_clean = re.sub(r"[\s:,\-_]+", "", str(spec["expected_key_hex"]).lower().removeprefix("0x"))
        exp_b = binascii.unhexlify(exp_clean)
        cmp_k = keystream[: len(exp_b)] if repeating_period is None else keystream[:repeating_period]
        checks["expected_key_match"] = (cmp_k == exp_b)

    recovered_hex = ""
    recovered_text = ""
    partial = False
    if target_ct is not None:
        if repeating_period is not None:
            rec_b = bytes(b ^ keystream[i % repeating_period] for i, b in enumerate(target_ct))
        else:
            use_len = min(len(target_ct), len(keystream))
            partial = len(target_ct) > len(keystream)
            rec_b = bytes(target_ct[i] ^ keystream[i] for i in range(use_len))
            checks["two_time_pad_invariant"] = (
                bytes(known_ct[i] ^ target_ct[i] for i in range(use_len))
                == bytes(known_pt[i] ^ rec_b[i] for i in range(use_len))
            )
        recovered_hex = rec_b.hex()
        recovered_text = rec_b.decode("utf-8", errors="replace")
        if "expected_plaintext" in spec and spec["expected_plaintext"] is not None:
            checks["expected_plaintext_match"] = (recovered_text == str(spec["expected_plaintext"]))

    return {
        "valid": bool(checks) and all(checks.values()),
        "keystream_hex": keystream.hex(),
        "keystream_len": len(keystream),
        "repeating_period": repeating_period,
        "recovered_target_hex": recovered_hex,
        "recovered_target_text": recovered_text,
        "partial": partial,
        "checks": checks,
    }


def _run_extended_math_checks(
    math_inputs: Sequence[Mapping[str, Any]] | Mapping[str, Any] | None,
) -> list[dict[str, Any]]:
    """Run modular_congruence, crt, rsa, ecdsa_nonce_reuse, and xor_keystream checks."""
    if not math_inputs:
        return []
    specs: list[tuple[str, Mapping[str, Any]]] = []
    if isinstance(math_inputs, Mapping):
        keys = set(math_inputs.keys())
        direct = (
            "kind" in keys
            or "type" in keys
            or {"a", "b", "modulus"} <= keys
            or {"x", "residues", "moduli"} <= keys
            or {"n", "e"} <= keys
            or {"sig1", "sig2"} <= keys
            or "signatures" in keys
            or {"known_plaintext", "known_ciphertext"} <= keys
            or {"known_plaintext_hex", "known_ciphertext_hex"} <= keys
        )
        if direct:
            specs.append((str(math_inputs.get("label") or math_inputs.get("kind") or "math_check"), math_inputs))
        else:
            for lbl, val in math_inputs.items():
                if isinstance(val, Mapping):
                    merged = dict(val)
                    if "kind" not in merged and "type" not in merged:
                        lk = str(lbl).strip().lower()
                        if lk in (
                            "mod", "modular", "modular_congruence", "congruence",
                            "crt", "rsa", "ecdsa_nonce_reuse", "ecdsa", "xor_keystream", "xor",
                        ):
                            merged["kind"] = lk
                    specs.append((str(merged.get("label") or lbl), merged))
    elif isinstance(math_inputs, Sequence) and not isinstance(math_inputs, (str, bytes)):
        for idx, item in enumerate(math_inputs):
            if isinstance(item, Mapping):
                specs.append((str(item.get("label") or item.get("kind") or f"check_{idx + 1}"), item))

    results: list[dict[str, Any]] = []
    for label, spec in specs[:16]:
        kind = str(spec.get("kind") or spec.get("type") or "").strip().lower()
        keys = set(spec.keys())
        if not kind:
            if {"a", "b", "modulus"} <= keys:
                kind = "modular_congruence"
            elif {"x", "residues", "moduli"} <= keys:
                kind = "crt"
            elif {"sig1", "sig2"} <= keys or "signatures" in keys or {"r", "s1", "s2"} <= keys:
                kind = "ecdsa_nonce_reuse"
            elif (
                "known_plaintext" in keys
                or "known_plaintext_hex" in keys
                or "plaintext" in keys
                or "crib" in keys
            ):
                kind = "xor_keystream"
            elif {"n", "e"} <= keys:
                kind = "rsa"
        elif kind in ("mod", "modular", "congruence"):
            kind = "modular_congruence"
        elif kind in ("chinese_remainder", "chinese_remainder_theorem"):
            kind = "crt"
        elif kind == "rsa_relation":
            kind = "rsa"
        elif kind in ("ecdsa", "ecdsa_reuse", "nonce_reuse"):
            kind = "ecdsa_nonce_reuse"
        elif kind in ("xor", "two_time_pad", "keystream", "xor_stream"):
            kind = "xor_keystream"

        try:
            if kind == "modular_congruence":
                res = verify_modular_congruence(spec["a"], spec["b"], spec["modulus"])
            elif kind == "crt":
                res = verify_crt_solution(spec["x"], spec["residues"], spec["moduli"])
            elif kind == "rsa":
                res = verify_rsa_relation(
                    spec["n"],
                    spec["e"],
                    c=spec.get("c"),
                    m=spec.get("m"),
                    p=spec.get("p"),
                    q=spec.get("q"),
                    d=spec.get("d"),
                )
            elif kind == "ecdsa_nonce_reuse":
                res = verify_ecdsa_nonce_reuse(spec)
            elif kind == "xor_keystream":
                res = recover_xor_keystream(spec)
            else:
                res = {"valid": False, "error": f"unsupported math check kind: {kind or 'unknown'}"}
        except (KeyError, TypeError, ValueError) as exc:
            res = {"valid": False, "error": str(exc)[:140]}
        results.append(
            {
                "kind": kind or "unknown",
                "label": label[:80],
                "valid": bool(res.get("valid", False)),
                "result": res,
            }
        )
    return results


def _analyze_source_patterns(source_snippet: str, description: str) -> list[dict[str, str]]:
    """Flag defensive source-code & protocol risk cues across SQL/SSTI/JWT/GraphQL/OAuth/Cache/WS/CRLF/CSV/ReDoS/SVG."""
    combined = f"{source_snippet or ''}\n{description or ''}"
    if not combined.strip():
        return []
    hits: list[dict[str, str]] = []
    for entry in _SOURCE_RISK_PATTERNS:
        m = entry["regex"].search(combined)
        if m:
            matched_cue = sanitize_untrusted_challenge_text(_strip_private_thought_traces(m.group(0)))[:80]
            hits.append(
                {
                    "pattern_id": entry["pattern_id"],
                    "label": entry["label"],
                    "standard_ref": entry["standard_ref"],
                    "protocol_hint": entry["protocol_hint"],
                    "matched_cue": matched_cue,
                    "defensive_fix": entry["defensive_fix"],
                }
            )
    return hits


def _map_protocol_interpretation(
    text: str,
    source_patterns: list[dict[str, str]],
    existing_refs: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Map detected protocol/source cues to structured RFC/protocol reference entries."""
    out: list[dict[str, Any]] = []
    seen_ids: set[str] = set()
    try:
        from intelligence.protocol_format_refs import lookup_ref

        for pat in source_patterns:
            hint = pat.get("protocol_hint") or ""
            if hint in ("SQL", "CSV", "Regex", "SVG/XML"):
                continue
            ref = lookup_ref(hint)
            if ref and ref["ref_id"] not in seen_ids:
                seen_ids.add(ref["ref_id"])
                out.append(
                    {
                        "ref_id": ref["ref_id"],
                        "name": ref["name"],
                        "spec_identifier": ref["spec_identifier"],
                        "key_fields": list(ref.get("key_fields") or [])[:4],
                        "security_considerations": list(ref.get("security_considerations") or [])[:3],
                    }
                )
        low = (text or "").lower()
        for cue, query in (
            ("http/2", "HTTP/2"),
            ("websocket", "WebSocket"),
            ("jwt", "JWT"),
            ("jwk", "JWK"),
            ("jws", "JWS"),
            ("oauth", "OAuth"),
            ("oidc", "OIDC"),
            ("saml", "SAML"),
            ("graphql", "GraphQL"),
            ("cors", "CORS"),
            ("dns", "DNS"),
            ("tls", "TLS"),
            ("sqlite", "SQLite"),
            ("png", "PNG"),
            ("pcap", "PCAP"),
            ("elf", "ELF"),
        ):
            if cue in low:
                ref = lookup_ref(query)
                if ref and ref["ref_id"] not in seen_ids:
                    seen_ids.add(ref["ref_id"])
                    out.append(
                        {
                            "ref_id": ref["ref_id"],
                            "name": ref["name"],
                            "spec_identifier": ref["spec_identifier"],
                            "key_fields": list(ref.get("key_fields") or [])[:4],
                            "security_considerations": list(ref.get("security_considerations") or [])[:3],
                        }
                    )
    except Exception:
        pass
    for ref in existing_refs:
        rid = str(ref.get("ref_id") or "")
        if rid and rid not in seen_ids:
            seen_ids.add(rid)
            out.append(dict(ref))
    return out[:6]


def _scrub_cot_deep(obj: Any) -> Any:
    """Recursively remove CoT metadata keys and strip <think> traces from strings."""
    if isinstance(obj, str):
        return _strip_private_thought_traces(obj)
    if isinstance(obj, list):
        return [_scrub_cot_deep(v) for v in obj]
    if isinstance(obj, dict):
        return {k: _scrub_cot_deep(v) for k, v in obj.items() if str(k).lower() not in _COT_STRIP_KEYS}
    return obj

_EVIDENCE_CATEGORY_HINTS: tuple[tuple[tuple[str, ...], str], ...] = (
    (("pcap", "pcapng", "tcp stream", "dns tunnel", "http/2 frame", "tls handshake", "har"), "network"),
    (("rsa", "aes-", "cbc", "ecb", "gcm", "ecdsa", "lcg", "mt19937", "lattice", "crt", "pem key", "xor key"), "crypto"),
    (("jwt", "oauth", "saml", "graphql", "cors", "csp", "cookie", "ssrf", "ssti", "xss", "sqli", "endpoint", "source map"), "web"),
    (("elf", "pe32", "pe64", "mach-o", ".pyc", ".wasm", ".apk", "dex", "disassembly", "deobfuscat", "ghidra"), "rev"),
    (("seccomp", "heap", "ptmalloc", "canary", "relro", "format string", "sigsegv", "core dump", "rop"), "pwn"),
    (("lsb", "bit-plane", "ihdr", "exif", "spectrogram", "dtmf", "zero-width", "whitespace", "polyglot"), "stego"),
    (("mft", "ext4", "fat32", "volatility", "memory dump", "sqlite wal", "evtx", "reflog", "slack space"), "forensics"),
    (("iam policy", "s3 bucket", "imds", "dockerfile", "kubernetes", "rbac", "tfstate", "terraform", "github actions"), "cloud"),
    (("gps dms", "whois", "chronoloc", "wayback", "username dataset"), "osint"),
    (("brainfuck", "esolang", "sat cnf", "z3", "crc poly", "protobuf wire", "ieee-754"), "misc"),
)


@dataclass
class _ChallengeState:
    challenge_id: str
    title: str
    description: str
    artifacts: list[str] = field(default_factory=list)
    team: SpecialistTeam | None = None
    last_trace: ReasoningTrace | None = None
    executed_fingerprints: set[str] = field(default_factory=set)
    verdict: VerificationVerdict = VerificationVerdict.NOT_TESTED
    flag_regex: str | None = None
    ev_counter: int = 0


class UnifiedCTFBrain:
    """Central orchestration API managing multi-challenge CTF reasoning state."""

    def __init__(
        self,
        registry: CTFSpecialistRegistry | None = None,
        max_concurrent_agents: int = 4,
        max_spawn_depth: int = 2,
        default_token_budget: int = 1500,
    ) -> None:
        self.registry = registry or build_default_registry()
        self.team_selector = DynamicTeamSelector(
            registry=self.registry,
            max_concurrent_agents=max_concurrent_agents,
        )
        self.task_planner = CTFTaskPlanner(max_spawn_depth=max_spawn_depth)
        self.task_scheduler = CTFTaskScheduler(
            max_workers=max_concurrent_agents,
            max_spawn_depth=max_spawn_depth,
        )
        self.hypothesis_engine = HypothesisEngine()
        self.contradiction_engine = ContradictionEngine()
        self.evidence_correlator = EvidenceCorrelator()
        self.context_manager = ContextManager(default_max_tokens=default_token_budget)
        self.reasoning_coordinator = ReasoningCoordinator(
            registry=self.registry,
            team_selector=self.team_selector,
            task_planner=self.task_planner,
            task_scheduler=self.task_scheduler,
            hypothesis_engine=self.hypothesis_engine,
            contradiction_engine=self.contradiction_engine,
            evidence_correlator=self.evidence_correlator,
            context_manager=self.context_manager,
        )
        self._lock = threading.Lock()
        self._challenges: dict[str, _ChallengeState] = {}

    def _get_or_require(self, challenge_id: str) -> _ChallengeState:
        with self._lock:
            state = self._challenges.get(challenge_id)
            if state is None:
                raise KeyError(f"Unknown challenge_id: {challenge_id!r}")
            return state

    def triage_and_plan(
        self,
        challenge_id: str,
        title: str,
        description: str,
        artifacts: list[str] | None = None,
        category_hint: str | None = None,
        operating_profile: OperatingProfile | str = OperatingProfile.BALANCED,
        flag_regex: str | None = None,
        candidates: list[dict[str, Any]] | None = None,
        run_dag_handler: TaskHandler | None = None,
    ) -> dict[str, Any]:
        """Run full 11-step intake, team selection, DAG planning, and verification."""
        with self._lock:
            state = self._challenges.get(challenge_id)
            if state is None:
                state = _ChallengeState(
                    challenge_id=challenge_id,
                    title=sanitize_untrusted_challenge_text(title),
                    description=sanitize_untrusted_challenge_text(description),
                    artifacts=list(artifacts or []),
                    flag_regex=flag_regex,
                )
                self._challenges[challenge_id] = state
            else:
                state.title = sanitize_untrusted_challenge_text(title)
                state.description = sanitize_untrusted_challenge_text(description)
                for art in artifacts or []:
                    if art not in state.artifacts:
                        state.artifacts.append(art)
                if flag_regex:
                    state.flag_regex = flag_regex
            known_fps = set(state.executed_fingerprints)

        trace = self.reasoning_coordinator.run_workflow(
            challenge_id=challenge_id,
            title=title,
            description=description,
            artifacts=list(state.artifacts),
            category_hint=category_hint,
            operating_profile=operating_profile,
            flag_regex=state.flag_regex,
            candidates=candidates,
            existing_fingerprints=known_fps,
            dag_handler=run_dag_handler,
            initial_team=state.team,
        )

        with self._lock:
            state.team = trace.team
            state.last_trace = trace
            state.verdict = trace.verdict
            for task in trace.tasks:
                if task.fingerprint and task.status in {"COMPLETED", "VERIFIED"}:
                    state.executed_fingerprints.add(task.fingerprint)

        return trace.to_dict()

    def _infer_category_from_observation(self, summary: str, kind: str, artifact: str) -> str | None:
        haystack = f"{kind} {artifact} {summary}".lower()
        for terms, category in _EVIDENCE_CATEGORY_HINTS:
            if any(term in haystack for term in terms):
                return category
        return None

    def register_observation(
        self,
        challenge_id: str,
        source: str,
        artifact_or_url: str,
        kind: str,
        summary: str,
        produced_by: str,
        confidence: float = 0.6,
        metadata: dict[str, Any] | None = None,
        reproducible_cmd: str = "",
        auto_reassign: bool = True,
    ) -> dict[str, Any]:
        """Register sanitized evidence, correlate across artifacts, and optionally rebalance team."""
        state = self._get_or_require(challenge_id)
        safe_summary = sanitize_untrusted_challenge_text(summary)
        safe_cmd = sanitize_untrusted_challenge_text(reproducible_cmd)

        with self._lock:
            state.ev_counter += 1
            ev_id = f"{challenge_id}-EV-{state.ev_counter:03d}"

        record = EvidenceRecord(
            evidence_id=ev_id,
            challenge_id=challenge_id,
            source=source,
            artifact_or_url=artifact_or_url,
            kind=kind,
            summary=safe_summary,
            content_hash="",
            produced_by=produced_by,
            confidence=max(0.0, min(1.0, float(confidence))),
            metadata=dict(metadata or {}),
            reproducible_cmd=safe_cmd,
        )
        canonical, is_new = self.evidence_correlator.add_evidence(record)

        reassigned = False
        inferred_cat = self._infer_category_from_observation(safe_summary, kind, artifact_or_url)
        if (
            is_new
            and auto_reassign
            and inferred_cat is not None
            and state.team is not None
            and inferred_cat != state.team.primary_category
            and confidence >= 0.72
        ):
            self.contradiction_engine.detect_category_conflict(
                challenge_id=challenge_id,
                source_a=state.team.verifier_id or "ORC-003",
                category_a=state.team.primary_category,
                confidence_a=0.70,
                source_b=produced_by,
                category_b=inferred_cat,
                confidence_b=confidence,
            )
            self.reassign_on_evidence(
                challenge_id=challenge_id,
                new_category=inferred_cat,
                evidence_record=canonical,
                reason=f"High-confidence {kind} observation shifted domain from {state.team.primary_category} to {inferred_cat}",
            )
            reassigned = True

        return {
            "evidence": canonical.to_dict(),
            "is_new": is_new,
            "reassigned": reassigned,
            "inferred_category": inferred_cat,
            "correlation_summary": self.evidence_correlator.summary(challenge_id),
        }

    def reassign_on_evidence(
        self,
        challenge_id: str,
        new_category: str,
        evidence_record: EvidenceRecord | None = None,
        reason: str = "",
    ) -> SpecialistTeam:
        """Live specialist team reassignment keeping verifier independence intact."""
        state = self._get_or_require(challenge_id)
        with self._lock:
            if state.team is None:
                state.team = self.team_selector.build_team(
                    challenge_id=challenge_id,
                    primary_category=new_category,
                    artifacts=list(state.artifacts),
                )
            else:
                state.team = self.team_selector.reassign_team(
                    team=state.team,
                    new_primary_category=new_category,
                    new_evidence=evidence_record,
                    reason=reason,
                    artifacts=list(state.artifacts),
                )
            return state.team

    def check_duplicate_work(
        self,
        challenge_id: str,
        strategy: str,
        specialist_id: str,
        artifact_scope: str = "",
    ) -> tuple[bool, str]:
        """Check whether an identical task fingerprint already ran for this challenge."""
        fp = self.task_planner.compute_fingerprint(
            challenge_id=challenge_id,
            strategy=strategy,
            specialist_id=specialist_id,
            artifact_scope=artifact_scope,
        )
        with self._lock:
            state = self._challenges.get(challenge_id)
            seen = fp in state.executed_fingerprints if state else False
        return seen or self.task_scheduler.has_fingerprint(fp), fp

    def analyze_educational_challenge(
        self,
        challenge_id: str,
        title: str,
        description: str,
        *,
        artifacts: list[str] | None = None,
        category_hint: str | None = None,
        source_snippet: str = "",
        math_inputs: Sequence[Mapping[str, Any]] | Mapping[str, Any] | None = None,
        evidence_items: Sequence[Any] | None = None,
        operating_profile: str = "BALANCED",
    ) -> dict[str, Any]:
        """
        Unified 12-capability educational challenge analysis pipeline:
          1. challenge decomposition
          2. technical concept & CWE/RFC identification
          3. deterministic math/algebraic constraint checking
             (modular_congruence, crt, rsa, ecdsa_nonce_reuse, xor_keystream)
          4. constraint interpretation
          5. source-code & protocol pattern comprehension
          6. protocol interpretation
          7. structured evidence analysis
          8. cross-specialist consultation summary
          9. independent hypothesis assessment
          10. contradiction detection
          11. calibrated uncertainty estimation (forced high on contradictions or failed math)
          12. reproducible non-CoT technical explanation
        """
        safe_title = sanitize_untrusted_challenge_text(_strip_private_thought_traces(str(title or "")))
        safe_desc = sanitize_untrusted_challenge_text(_strip_private_thought_traces(str(description or "")))
        raw_snippet = _strip_private_thought_traces(str(source_snippet or ""))
        injection_flags: list[str] = list(detect_injection_attempts(f"{title}\n{description}\n{source_snippet}"))

        # Run full 11-step intake & verifiable knowledge application
        trace_dict = self.triage_and_plan(
            challenge_id=challenge_id,
            title=safe_title,
            description=safe_desc,
            artifacts=list(artifacts or []),
            category_hint=category_hint,
            operating_profile=operating_profile,
        )
        ka = trace_dict.get("knowledge_applied") if isinstance(trace_dict.get("knowledge_applied"), dict) else {}

        # 7. Structured evidence analysis (sanitize, strip CoT, register in correlator)
        ingested_evidence: list[dict[str, Any]] = []
        contradiction_msgs: list[str] = []
        seen_c: set[str] = set()

        def _add_contradiction(msg: Any) -> None:
            txt = sanitize_untrusted_challenge_text(_strip_private_thought_traces(str(msg or "")))[:300]
            if txt and txt.lower() not in seen_c:
                seen_c.add(txt.lower())
                contradiction_msgs.append(txt)

        for idx, item in enumerate(list(evidence_items or [])[:24], start=1):
            if isinstance(item, Mapping):
                clean_item = _scrub_cot_deep(dict(item))
                ev_summary = str(clean_item.get("summary") or clean_item.get("value") or json.dumps(clean_item, default=str))
                ev_src = str(clean_item.get("source") or "educational_analysis")
                ev_art = str(clean_item.get("artifact_or_url") or clean_item.get("artifact") or f"evidence_{idx}")
                ev_kind = str(clean_item.get("kind") or "observation")
                ev_by = str(clean_item.get("produced_by") or "EDU-001")
                try:
                    ev_conf = float(clean_item.get("confidence", 0.65))
                except (TypeError, ValueError):
                    ev_conf = 0.65
                if clean_item.get("contradicts") or clean_item.get("conflict"):
                    _add_contradiction(f"Evidence item #{idx} flags conflict: {ev_summary[:180]}")
                ev_meta = {k: v for k, v in clean_item.items() if k not in ("summary", "source", "artifact_or_url", "kind", "produced_by", "confidence")}
                raw_check_str = json.dumps(clean_item, default=str)
            else:
                ev_summary = _strip_private_thought_traces(str(item or ""))
                ev_src = "educational_analysis"
                ev_art = f"evidence_{idx}"
                ev_kind = "observation"
                ev_by = "EDU-001"
                ev_conf = 0.65
                ev_meta = {}
                raw_check_str = str(item or "")

            for fl in detect_injection_attempts(raw_check_str):
                if fl not in injection_flags:
                    injection_flags.append(fl)

            obs = self.register_observation(
                challenge_id=challenge_id,
                source=ev_src,
                artifact_or_url=ev_art,
                kind=ev_kind,
                summary=ev_summary,
                produced_by=ev_by,
                confidence=ev_conf,
                metadata=ev_meta,
                auto_reassign=False,
            )
            ingested_evidence.append(obs["evidence"])

        # Detect naive opposing evidence pairs (e.g., same claim marked true vs false or conflicting explicit values)
        if len(ingested_evidence) >= 2:
            by_art_kind: dict[tuple[str, str], list[dict[str, Any]]] = {}
            for ev in ingested_evidence:
                key = (str(ev.get("artifact_or_url") or ""), str(ev.get("kind") or ""))
                by_art_kind.setdefault(key, []).append(ev)
            for (art_k, kind_k), group in by_art_kind.items():
                distinct_summaries = {str(g.get("summary") or "").strip().lower() for g in group if str(g.get("summary") or "").strip()}
                if len(distinct_summaries) >= 2 and kind_k in ("claim", "verdict", "flag_candidate", "status", "measurement"):
                    vals_sorted = sorted(distinct_summaries)
                    _add_contradiction(f"Conflicting {kind_k} records for '{art_k}' ({len(distinct_summaries)} distinct values).")
                    self.contradiction_engine.detect_verdict_conflict(
                        challenge_id=challenge_id,
                        subject=f"{kind_k}:{art_k}",
                        specialist_a=str(group[0].get("produced_by") or "EDU-001"),
                        verdict_a=vals_sorted[0][:80],
                        specialist_b=str(group[1].get("produced_by") or "EDU-001"),
                        verdict_b=vals_sorted[1][:80],
                        evidence_a=[str(group[0].get("evidence_id") or "")],
                        evidence_b=[str(group[1].get("evidence_id") or "")],
                    )

        # Also pull open contradictions already tracked in ContradictionEngine
        for c_rec in self.contradiction_engine.list_for_challenge(challenge_id):
            c_dict = c_rec.to_dict() if hasattr(c_rec, "to_dict") else dict(c_rec)
            topic = str(c_dict.get("topic") or "contradiction")
            _add_contradiction(f"{topic}: {c_dict.get('claim_a', '')} vs {c_dict.get('claim_b', '')}")

        # 3. Deterministic math & algebraic constraint checking
        math_checks = _run_extended_math_checks(math_inputs)
        failed_math = [m for m in math_checks if not m["valid"]]
        for fm in failed_math:
            res_d = fm.get("result") if isinstance(fm.get("result"), Mapping) else {}
            err_msg = str(res_d.get("error") or "").strip()
            if not err_msg and isinstance(res_d.get("checks"), Mapping):
                bad_keys = [k for k, v in res_d["checks"].items() if not v]
                err_msg = f"failed checks: {', '.join(bad_keys)}" if bad_keys else "invariant mismatch"
            _add_contradiction(f"Deterministic {fm['kind']} check '{fm['label']}' failed ({err_msg or 'invalid'})")

        # 5. Source-code & protocol pattern comprehension
        source_patterns = _analyze_source_patterns(raw_snippet, safe_desc)

        # 2. Technical concepts & CWE/RFC tags (augment with source patterns)
        concepts: list[dict[str, str]] = list(ka.get("identified_concepts") or [])
        seen_concepts = {str(c.get("concept") or "") for c in concepts}
        for sp in source_patterns:
            pid = sp["pattern_id"]
            if pid not in seen_concepts:
                seen_concepts.add(pid)
                concepts.append(
                    {
                        "concept": pid,
                        "standard_ref": sp["standard_ref"],
                        "matched_cues": sp["matched_cue"],
                    }
                )

        # 6. Protocol interpretation mapped to RFC/protocol refs
        protocol_interpretation = _map_protocol_interpretation(
            f"{safe_title} {safe_desc} {raw_snippet}",
            source_patterns,
            list(ka.get("protocol_refs") or []),
        )

        # 4. Constraint interpretation
        constraints: list[str] = list(ka.get("constraints") or [])
        for mc in math_checks:
            c_tag = f"deterministic_math:{mc['kind']}:{'pass' if mc['valid'] else 'fail'}"
            if c_tag not in constraints:
                constraints.append(c_tag)
        for sp in source_patterns:
            c_tag = f"source_pattern:{sp['pattern_id']} ({sp['standard_ref']})"
            if c_tag not in constraints:
                constraints.append(c_tag)

        # 1. Challenge decomposition
        decomposition: list[str] = list(ka.get("decomposed_subgoals") or [])
        if raw_snippet:
            decomposition.append(
                f"Review supplied source snippet ({len(source_patterns)} risk pattern cue(s) detected) for trust-boundary flaws."
            )
        if math_checks:
            decomposition.append(
                f"Verify {len(math_checks)} deterministic math/algebraic constraint check(s) independently."
            )

        # 7. Evidence summary
        ev_summary_obj = {
            "total_records": len(self.evidence_correlator.list_for_challenge(challenge_id)),
            "ingested_this_call": len(ingested_evidence),
            "correlation_summary": self.evidence_correlator.summary(challenge_id),
            "records": ingested_evidence,
        }

        # 8. Cross-specialist consultation summary
        consultations = list(ka.get("cross_specialist_consultations") or [])

        # 11. Calibrated uncertainty (FORCED high on contradictions or failed math checks)
        has_contradiction = bool(contradiction_msgs)
        has_failed_math = bool(failed_math)
        if has_contradiction or has_failed_math:
            uncertainty = {
                "level": "high",
                "score": 0.90 if (has_contradiction and has_failed_math) else 0.82,
                "basis": (
                    f"Forced high uncertainty: {len(contradiction_msgs)} contradiction(s) "
                    f"and {len(failed_math)} failed deterministic math check(s)."
                ),
            }
        elif math_checks and not has_failed_math and (ingested_evidence or source_patterns):
            uncertainty = {
                "level": "low",
                "score": 0.18,
                "basis": "All deterministic math checks passed with supporting evidence and zero contradictions.",
            }
        elif math_checks and not has_failed_math:
            uncertainty = {
                "level": "low",
                "score": 0.22,
                "basis": "Deterministic math/algebraic checks passed with zero contradictions.",
            }
        else:
            base_unc = ka.get("uncertainty_estimate") or {"level": "medium", "score": 0.55, "basis": "Awaiting verification."}
            uncertainty = {
                "level": str(base_unc.get("level") or "medium"),
                "score": float(base_unc.get("score", 0.55)),
                "basis": str(base_unc.get("basis") or "Awaiting independent verification."),
            }

        # 9. Independent hypothesis assessment (never self-certified)
        ranked_hyps = [h.to_dict() for h in self.hypothesis_engine.rank(challenge_id)]
        if has_contradiction or has_failed_math:
            review_status = "review_required"
        elif math_checks and not has_failed_math:
            review_status = "verified_deterministic"
        else:
            review_status = "pending_deterministic_verification"

        hypothesis_assessment = {
            "primary_category": trace_dict.get("primary_category", "misc"),
            "verifier_id": trace_dict.get("verifier_id", ""),
            "review_status": review_status,
            "self_certified": False,
            "ranked_hypotheses": ranked_hyps,
            "verification_strategy_ids": list(ka.get("verification_strategy_ids") or []),
        }

        # 12. Reproducible non-CoT technical explanation
        passed_math_n = len(math_checks) - len(failed_math)
        expl_parts = [
            f"Challenge '{safe_title}' ({challenge_id}) classified as {trace_dict.get('primary_category', 'misc')}.",
            f"Decomposition covers {len(decomposition)} ordered subgoal(s) with {len(concepts)} concept tag(s).",
        ]
        if math_checks:
            expl_parts.append(f"Deterministic math verification: {passed_math_n}/{len(math_checks)} check(s) passed.")
        if source_patterns:
            pat_names = ", ".join(f"{p['pattern_id']} ({p['standard_ref']})" for p in source_patterns[:6])
            expl_parts.append(f"Source/protocol cues flagged: {pat_names}.")
        if protocol_interpretation:
            ref_names = ", ".join(f"{r['ref_id']} {r['name']}" for r in protocol_interpretation[:4])
            expl_parts.append(f"Protocol references mapped: {ref_names}.")
        if contradiction_msgs:
            expl_parts.append(f"Contradictions detected ({len(contradiction_msgs)}): hold final claims pending arbitration.")
        expl_parts.append(
            f"Calibrated uncertainty={uncertainty['level']} ({uncertainty['score']:.2f}); review_status={review_status}."
        )
        if ka.get("playbook_id"):
            expl_parts.append(
                f"Applied playbook {ka['playbook_id']} with {len(ka.get('skill_ids', []))} skill(s) and "
                f"{len(ka.get('kb_doc_ids', []))} read-only KB reference(s)."
            )
        explanation = _strip_private_thought_traces(" ".join(expl_parts))

        result = {
            "challenge_id": challenge_id,
            "title": safe_title,
            "primary_category": trace_dict.get("primary_category", "misc"),
            "secondary_categories": list(trace_dict.get("secondary_categories") or []),
            "injection_flags": injection_flags,
            # All 12 Section-6 capabilities
            "challenge_decomposition": decomposition,
            "concepts": concepts,
            "math_checks": math_checks,
            "math_checks_all_valid": (not has_failed_math) if math_checks else None,
            "constraints": constraints,
            "source_patterns": source_patterns,
            "protocol_interpretation": protocol_interpretation,
            "evidence_analysis": ev_summary_obj,
            "cross_specialist_consultations": consultations,
            "hypothesis_assessment": hypothesis_assessment,
            "contradictions": contradiction_msgs,
            "uncertainty": uncertainty,
            "explanation": explanation,
            "knowledge_applied": ka,
        }
        return _scrub_cot_deep(result)

    def recommend_next_action(self, challenge_id: str) -> dict[str, Any]:
        """Recommend the single highest-value next action from live challenge state."""
        state = self._get_or_require(challenge_id)
        open_contradictions = self.contradiction_engine.open_for_challenge(challenge_id)
        ranked_hyps = self.hypothesis_engine.rank(challenge_id)
        evidence_count = len(self.evidence_correlator.list_for_challenge(challenge_id))

        if state.verdict == VerificationVerdict.VERIFIED:
            return {
                "challenge_id": challenge_id,
                "action": "finalize_writeup",
                "recommended_specialist": "EDU-009",
                "reason": "Flag/objective independently VERIFIED; produce reproducible writeup & defensive remediation.",
                "verdict": state.verdict.value,
            }

        high_c = [c for c in open_contradictions if c.severity == "high"]
        if high_c:
            return {
                "challenge_id": challenge_id,
                "action": "arbitrate_contradiction",
                "recommended_specialist": "ORC-015",
                "target_id": high_c[0].contradiction_id,
                "reason": f"Resolve blocking high-severity contradiction ({high_c[0].topic}) before verification.",
                "verdict": state.verdict.value,
            }

        if state.verdict == VerificationVerdict.CANDIDATE and state.team is not None:
            return {
                "challenge_id": challenge_id,
                "action": "independent_verify",
                "recommended_specialist": state.team.verifier_id,
                "reason": "Candidate awaits independent verification sign-off with linked evidence.",
                "verdict": state.verdict.value,
            }

        if ranked_hyps:
            top = ranked_hyps[0]
            if top.status in {"PENDING", "TESTING", "INCONCLUSIVE"}:
                return {
                    "challenge_id": challenge_id,
                    "action": "test_hypothesis",
                    "recommended_specialist": top.assigned_specialist,
                    "target_id": top.hypothesis_id,
                    "reason": f"Highest-priority active hypothesis (conf={top.confidence:.2f}, unc={top.uncertainty:.2f}).",
                    "verdict": state.verdict.value,
                }

        fallback_spec = state.team.members[0].specialist_id if state.team and state.team.members else "ORC-001"
        return {
            "challenge_id": challenge_id,
            "action": "gather_evidence",
            "recommended_specialist": fallback_spec,
            "reason": f"Only {evidence_count} evidence record(s) collected; inspect additional artifacts or hints.",
            "verdict": state.verdict.value,
        }

    def get_active_teams(self) -> dict[str, dict[str, Any]]:
        """Return serialized active specialist teams keyed by ``challenge_id``."""
        with self._lock:
            return {
                cid: state.team.to_dict()
                for cid, state in self._challenges.items()
                if state.team is not None
            }

    def snapshot(self, challenge_id: str | None = None) -> dict[str, Any]:
        """Return full observability snapshot across one or all tracked challenges."""
        reg_stats = self.registry.stats()
        with self._lock:
            selected: list[tuple[str, str, str, int, int, dict[str, Any] | None]] = []
            ids = [challenge_id] if challenge_id else list(self._challenges.keys())
            for cid in ids:
                state = self._challenges.get(cid)
                if state is None:
                    continue
                selected.append(
                    (
                        cid,
                        state.title,
                        state.verdict.value,
                        len(state.artifacts),
                        len(state.executed_fingerprints),
                        state.team.to_dict() if state.team else None,
                    )
                )

        challenge_views: dict[str, dict[str, Any]] = {}
        for cid, title, verdict_val, art_count, fp_count, team_dict in selected:
            challenge_views[cid] = {
                "challenge_id": cid,
                "title": title,
                "verdict": verdict_val,
                "artifact_count": art_count,
                "executed_fingerprints_count": fp_count,
                "team": team_dict,
                "evidence": self.evidence_correlator.summary(cid),
                "hypotheses": self.hypothesis_engine.summary(cid),
                "contradictions": self.contradiction_engine.summary(cid),
                "next_action": self.recommend_next_action(cid),
            }
        return {
            "registry_stats": reg_stats,
            "registered_specialists": reg_stats["total_specialists"],
            "max_concurrent_agents": self.team_selector.max_concurrent_agents,
            "active_challenges": len(challenge_views),
            "challenges": challenge_views,
        }


__all__ = [
    "UnifiedCTFBrain",
    "recover_xor_keystream",
    "verify_ecdsa_nonce_reuse",
]
