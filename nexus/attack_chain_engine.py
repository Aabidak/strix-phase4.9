#!/usr/bin/env python3
"""
STRIX Phase 3 — Attack-Chain Intelligence Engine (`nexus/attack_chain_engine.py`).

Implements:
  - AttackChainGraph (extends KnowledgeGraph with typed chain/precondition/boundary edges)
  - AttackChainAnalyzer (identifies cross-finding & cross-endpoint security relationships)
  - ChainValidationEngine (safe, non-destructive, scope-enforced precondition validation)
  - ChainEvidenceCollector (binds every chain step to verifiable evidence provenance)
  - AttackChainEngine (coordinates discovery, validation, AG-12 verification, persistence)

HARD SAFETY & HONESTY INVARIANTS:
  1. A chain NEVER becomes CONFIRMED merely because its individual findings exist.
  2. CONFIRMED requires BOTH validated preconditions AND independent AG-12 verification.
  3. Validation is strictly non-destructive, read/comparison-based, and bounded by ScopeManifest.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from typing import Any

from enterprise.safety import (
    ScopeEnforcingRedirectHandler,
    ScopeManifest,
    check_emergency_stop,
    is_in_scope,
    is_third_party_host,
    redact_sensitive,
    verify_target_consistency,
)
from enterprise.state import AssessmentStateStore
from nexus.knowledge_graph import KnowledgeGraph

CHAIN_STATES = (
    "DISCOVERED",
    "UNDER_INVESTIGATION",
    "PARTIALLY_VALIDATED",
    "CONFIRMED",
    "REJECTED",
    "INCONCLUSIVE",
)

# Phase 4 canonical chain classifications (Section 8)
CHAIN_CLASSIFICATIONS = (
    "THEORETICAL_CHAIN",
    "PARTIALLY_VALIDATED_CHAIN",
    "REPRODUCIBLE_ATTACK_CHAIN",
)

_CHAIN_SEV_RANK = {"info": 0, "low": 1, "medium": 2, "high": 3, "critical": 4}

# Query parameters whose VALUES materially select distinct application routes, actions, or RPC operations
MATERIAL_IDENTITY_QUERY_KEYS: frozenset[str] = frozenset({
    "action", "route", "r", "controller", "module", "mod", "page", "view",
    "op", "operation", "operationname", "cmd", "command", "method", "task",
    "func", "function", "handler", "service", "do", "event", "subaction",
    "tab", "section", "resource", "endpoint", "target_route", "rpc",
    "step", "mode", "type", "format", "version", "v", "api_version",
})

# Ephemeral cache-buster / analytics noise query keys ignored during endpoint identity comparison
_NOISE_QUERY_KEYS: frozenset[str] = frozenset({
    "_", "_ts", "ts", "timestamp", "cb", "cachebuster", "nocache", "rnd", "rand",
    "utm_source", "utm_medium", "utm_campaign", "utm_term", "utm_content", "fbclid", "gclid",
})


def normalize_endpoint_identity(raw_endpoint: Any) -> str:
    """
    Canonical endpoint identity normalizer (Phase 4.8.3 Final Closure):
      - Collapses payload/value/cache-buster variations on the same parameter surface
        (e.g. `/rest/products/search?q=apple&_ts=1` and `/rest/products/search?q=orange` -> `/rest/products/search?q=*`).
      - Preserves distinctions when query parameters materially define route/operation identity:
          * Route/action/RPC dispatch values (`?route=account/login` vs `?route=admin/delete`,
            `?action=getProfile` vs `?action=deleteUser`, `?operationName=GetUser` vs `?operationName=UpdateRole`).
          * Distinct parameter-name attack surfaces (`/api/users?id=101` -> `/api/users?id=*`
            vs `/api/users?role=admin` -> `/api/users?role=*`).
          * Explicit non-GET HTTP verbs (`POST /api/users` vs `/api/users`).
    """
    s = str(raw_endpoint or "/").strip()
    if not s:
        return "/"

    verb = ""
    m_lead = re.match(r"^(GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s+(\S.*)$", s, re.IGNORECASE)
    if m_lead:
        verb = m_lead.group(1).upper()
        s = m_lead.group(2).strip()
    m_trail = re.match(r"^(\S+?)\s+\((GET|POST|PUT|DELETE|PATCH|OPTIONS|HEAD)\s*\).*$", s, re.IGNORECASE)
    if m_trail:
        s = m_trail.group(1).strip()
        if not verb:
            verb = m_trail.group(2).upper()
    elif " (" in s:
        s = s.split(" (", 1)[0].strip()

    s = s.split("#", 1)[0].strip()
    query_str = ""
    if s.startswith(("http://", "https://")):
        try:
            parsed = urllib.parse.urlparse(s)
            path_part = parsed.path or "/"
            query_str = parsed.query or ""
        except Exception:
            path_part = s.split("?", 1)[0]
            query_str = s.split("?", 1)[1] if "?" in s else ""
    else:
        if "?" in s:
            path_part, query_str = s.split("?", 1)
        else:
            path_part = s

    path_part = re.sub(r"/{2,}", "/", path_part.strip() or "/")
    if not path_part.startswith("/"):
        path_part = "/" + path_part
    if len(path_part) > 1 and path_part.endswith("/"):
        path_part = path_part.rstrip("/")

    norm_q_tokens: list[str] = []
    if query_str:
        seen_q: set[str] = set()
        for raw_k, raw_v in urllib.parse.parse_qsl(query_str, keep_blank_values=True):
            k_clean = raw_k.strip()
            if not k_clean:
                continue
            k_low = k_clean.lower()
            if k_low in _NOISE_QUERY_KEYS:
                continue
            if k_low in MATERIAL_IDENTITY_QUERY_KEYS:
                v_clean = raw_v.strip()
                tok = f"{k_low}={v_clean}" if v_clean else f"{k_low}=*"
            else:
                tok = f"{k_low}=*"
            if tok not in seen_q:
                seen_q.add(tok)
                norm_q_tokens.append(tok)
        norm_q_tokens.sort()

    canon = f"{path_part}?{'&'.join(norm_q_tokens)}" if norm_q_tokens else path_part
    if verb and verb != "GET":
        return f"{verb} {canon}"
    return canon


def chain_has_active_execution_evidence(
    chain: dict[str, Any],
    *,
    active_task_endpoints: set[str] | None = None,
    active_task_finding_ids: set[str] | None = None,
) -> bool:
    """
    Return True ONLY when a live-run attack chain has genuine supporting execution records
    (non-passive live validation check, chain probe evidence reference, or a currently running
    specialist task targeting its endpoints/constituent findings).
    Passively generated heuristic candidate combinations MUST NOT be counted as active investigations.
    """
    st = str(chain.get("validation_state") or "DISCOVERED").upper()
    if st not in ("UNDER_INVESTIGATION", "PARTIALLY_VALIDATED", "DISCOVERED"):
        return False

    for ck in (chain.get("validation_checks") or []):
        if not isinstance(ck, dict):
            continue
        if ck.get("event") == "lifecycle_transition":
            continue
        chk_name = str(ck.get("check") or "").strip().lower()
        if chk_name and chk_name != "evidence_sufficiency_review":
            return True

    for ref in (chain.get("evidence_refs") or []):
        rs = str(ref or "").strip().lower()
        if rs.startswith(("chain_probe:", "ag12_chain:", "exec:", "dte:", "probe:")):
            return True

    if active_task_finding_ids:
        rel_fids = {str(x).strip() for x in (chain.get("related_finding_ids") or []) if str(x).strip()}
        if rel_fids & active_task_finding_ids:
            return True

    if active_task_endpoints:
        c_eps = {normalize_endpoint_identity(e) for e in (chain.get("endpoints") or []) if str(e or "").strip()}
        c_paths = {ep.split(" ", 1)[-1].split("?", 1)[0] for ep in c_eps}
        if (c_eps & active_task_endpoints) or (c_paths & active_task_endpoints):
            return True

    return False


def classify_attack_chain_impact(
    chain: dict[str, Any],
    constituent_findings: list[dict[str, Any]] | None = None,
) -> dict[str, str]:
    """
    Phase 4 Attack-Chain Impact & Anti-Inflation Classifier (Section 8):
      - Distinguishes `potential_impact` vs `demonstrated_impact`
      - Classifies chains into THEORETICAL_CHAIN | PARTIALLY_VALIDATED_CHAIN | REPRODUCIBLE_ATTACK_CHAIN
      - Prevents a collection of individually weak (info/low) findings from automatically
        inflating into a Critical attack chain without confirmed high-impact proof.
    """
    st = str(chain.get("validation_state") or "DISCOVERED").upper()
    ind_ver = str(chain.get("independent_verification_state") or "PENDING").upper()
    pot = str(chain.get("potential_impact") or chain.get("business_impact") or "Potential chained impact pending validation.")

    sevs = [
        str((f or {}).get("severity") or "medium").lower().strip()
        for f in (constituent_findings or [])
        if isinstance(f, dict)
    ]
    all_weak = bool(sevs) and all(_CHAIN_SEV_RANK.get(s, 1) <= 1 for s in sevs)
    cap_reason = ""
    if all_weak:
        cap_reason = "weak_constituent_findings_cap:individually_low_or_info_findings_cannot_auto_escalate_to_critical"

    if st == "CONFIRMED" and ind_ver == "ACCEPTED":
        cls = "REPRODUCIBLE_ATTACK_CHAIN"
        demo = (
            f"Independently reproduced by {chain.get('verified_by') or 'AG-12'} with verified preconditions "
            f"({len(chain.get('evidence_refs') or [])} evidence ref(s)): {pot[:260]}"
        )
        if all_weak:
            demo = f"[Capped <= Medium due to low/info constituents] {demo}"
    elif st == "PARTIALLY_VALIDATED":
        cls = "PARTIALLY_VALIDATED_CHAIN"
        demo = "Safe precondition checks partially passed; awaiting independent AG-12 reproduction before confirming demonstrated impact."
    elif st == "REJECTED":
        cls = "THEORETICAL_CHAIN"
        demo = "Disproved during controlled validation or independent AG-12 verification (no demonstrated chain impact)."
    else:
        cls = "THEORETICAL_CHAIN"
        demo = "Not yet reproduced end-to-end; impact remains theoretical until preconditions and AG-12 verification succeed."

    return {
        "potential_impact": pot[:600],
        "demonstrated_impact": demo[:600],
        "chain_classification": cls,
        "severity_cap_reason": cap_reason,
    }

# Declarative, evidence-backed attack-chain relationship patterns (never auto-confirmed!)
CHAIN_PATTERNS: list[dict[str, Any]] = [
    {
        "pattern_id": "id_disclosure_to_authz_bypass",
        "title": "Identifier/Metadata Disclosure -> Missing Authorization Enforcement -> Sensitive Account/Workflow Access",
        "step_keywords": [
            ("user_id", "identifier", "email", "whoami", "enumeration", "debug", "config", "metrics", "info disclosure", "excessive data", "cwe-200"),
            ("bola", "idor", "bfla", "authorization", "missing authorization", "ownership", "basket", "order", "admin", "access control", "cwe-639", "cwe-862", "cwe-863", "cwe-284"),
        ],
        "trust_boundaries": ["Unauthenticated/Ordinary User -> Peer Account / Privileged Resource"],
        "preconditions": [
            "An accessible endpoint discloses valid account/object identifiers or privileged feature routes",
            "Target resource endpoint fails to verify caller ownership or role authorization for those identifiers",
            "Controlled comparison confirms unauthorized caller receives restricted account/workflow data",
        ],
        "business_impact": "Unauthorized access to other users' account records or privileged administrative workflows.",
    },
    {
        "pattern_id": "auth_weakness_to_privileged_access",
        "title": "Authentication / Session Weakness -> Privileged Function Access",
        "step_keywords": [
            ("jwt", "session", "cookie", "auth", "login", "password", "token", "cwe-287", "cwe-384", "cwe-614"),
            ("admin", "bfla", "privilege", "role", "config", "debug", "internal", "cwe-862", "cwe-285", "cwe-269"),
        ],
        "trust_boundaries": ["Anonymous/Session Boundary -> Administrative Control Plane"],
        "preconditions": [
            "Authentication or session boundary exhibits a verifiable weakness",
            "Privileged endpoint accepts weak/missing authentication or permits role transition",
            "Controlled verification confirms boundary enforcement failure",
        ],
        "business_impact": "Elevation from unauthenticated or ordinary user context to administrative functionality.",
    },
    {
        "pattern_id": "cors_and_sensitive_endpoint",
        "title": "Permissive Credentialed CORS -> Cross-Origin Exposure of Sensitive API Data",
        "step_keywords": [
            ("cors", "access-control-allow-origin", "cwe-942"),
            ("debug", "metrics", "user", "profile", "account", "session", "cookie", "sensitive", "api", "cwe-200", "cwe-862"),
        ],
        "trust_boundaries": ["Untrusted Third-Party Browser Origin -> Authenticated Application API"],
        "preconditions": [
            "API reflects arbitrary Origin header alongside Access-Control-Allow-Credentials: true",
            "Affected endpoint serves sensitive user or internal application state",
            "Browser cross-origin policy would allow an untrusted origin to read the response",
        ],
        "business_impact": "Cross-origin disclosure of authenticated or sensitive API responses to untrusted web origins.",
    },
    {
        "pattern_id": "input_validation_to_sensitive_data",
        "title": "Input Validation / Query Weakness -> Unauthorized Data Exposure",
        "step_keywords": [
            ("sql", "nosql", "injection", "query", "search", "ssti", "xss", "cwe-89", "cwe-943", "cwe-79"),
            ("user", "credential", "admin", "password", "database", "account", "disclosure", "auth", "cwe-200", "cwe-287"),
        ],
        "trust_boundaries": ["Untrusted Input Parameter -> Backend Data Store / Auth Logic"],
        "preconditions": [
            "Input parameter alters backend query or control flow beyond benign control baseline",
            "Observed behavior differs materially from safe baseline query response",
            "Resulting exposure crosses an authorization or confidentiality boundary",
        ],
        "business_impact": "Bypass of application query/auth boundaries leading to unauthorized access to protected records.",
    },
    {
        "pattern_id": "upload_or_misconfig_to_retrieval",
        "title": "Exposed File/Config Surface -> Sensitive Artifact Retrieval",
        "step_keywords": [
            ("upload", "ftp", "directory", "listing", "traversal", "backup", "sourcemap", "openapi", "swagger", "cwe-22", "cwe-434", "cwe-548"),
            ("secret", "config", "key", "token", "metrics", "credential", "disclosure", "exposure", "cwe-200", "cwe-538"),
        ],
        "trust_boundaries": ["Public Static/File Surface -> Internal Configuration or Private Files"],
        "preconditions": [
            "File listing, upload, or static route exposes internal artifacts",
            "Direct retrieval succeeds without required authentication/authorization",
            "Retrieved response contains measurable sensitive metadata or protected configuration",
        ],
        "business_impact": "Exposure of internal configuration, backup artifacts, or non-public application files.",
    },
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _finding_blob(f: dict[str, Any]) -> str:
    return " ".join([
        str(f.get("title") or ""),
        str(f.get("category") or ""),
        str(f.get("cwe") or ""),
        str(f.get("endpoint") or ""),
        str(f.get("description") or ""),
        str(f.get("summary") or ""),
    ]).lower()


def compute_chain_seal(chain: dict[str, Any]) -> str:
    payload = {
        "chain_id": chain.get("chain_id", ""),
        "related_finding_ids": sorted(list(chain.get("related_finding_ids") or [])),
        "endpoints": sorted(list(chain.get("endpoints") or [])),
        "validation_state": chain.get("validation_state", ""),
        "independent_verification_state": chain.get("independent_verification_state", ""),
        "evidence_refs": sorted(list(chain.get("evidence_refs") or [])),
        "verified_by": chain.get("verified_by", ""),
    }
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode("utf-8")).hexdigest()


def verify_chain_seal(chain: dict[str, Any]) -> bool:
    seal = str(chain.get("seal_sha256") or "").strip().lower()
    if len(seal) != 64 or not re.fullmatch(r"[0-9a-f]{64}", seal):
        return False
    return seal == compute_chain_seal(chain).lower()


def _chain_endpoints_compatible(req_ep: str, ver_ep: str) -> bool:
    a = str(req_ep or "").strip().split("?", 1)[0].rstrip("/").lower() or "/"
    b = str(ver_ep or "").strip().split("?", 1)[0].rstrip("/").lower() or "/"
    if a == b:
        return True
    if a == "/" or b == "/":
        return False
    for tmpl, concrete in ((a, b), (b, a)):
        if "{" in tmpl and "}" in tmpl:
            pat = "^" + re.sub(r"\\\{[^}]+\\\}", r"[^/]+", re.escape(tmpl)) + "$"
            if re.match(pat, concrete):
                return True
    return False


class AttackChainGraph:
    """Extends STRIX KnowledgeGraph with typed attack-chain, precondition, and trust-boundary edges."""

    def __init__(self, store: AssessmentStateStore):
        self.store = store
        self.kg = KnowledgeGraph(store.db_path)

    def record_chain(self, chain: dict[str, Any]) -> None:
        cid = str(chain["chain_id"])
        cnode = f"chain:{cid}"
        self.kg.upsert_node(
            cnode,
            "AttackChain",
            f"{cid} [{chain.get('validation_state', 'DISCOVERED')}] {str(chain.get('title') or '')[:70]}",
            {
                "validation_state": chain.get("validation_state", "DISCOVERED"),
                "independent_verification_state": chain.get("independent_verification_state", "PENDING"),
                "confidence": chain.get("confidence", 0.0),
                "endpoints": chain.get("endpoints") or [],
            },
        )
        for fid in (chain.get("related_finding_ids") or []):
            vnode = f"vuln:{fid}"
            self.kg.upsert_node(vnode, "Vulnerability", str(fid), {"finding_id": fid})
            self.kg.add_edge(vnode, "CONTRIBUTES_TO_CHAIN", cnode, {"chain_id": cid})
        for ep in (chain.get("endpoints") or []):
            enode = f"ep:{re.sub(r'[^a-z0-9]+', '_', str(ep).lower()).strip('_') or 'root'}"
            self.kg.upsert_node(enode, "Endpoint", str(ep), {"path": ep})
            self.kg.add_edge(cnode, "TRAVERSES_ENDPOINT", enode)
        for tb in (chain.get("trust_boundaries") or []):
            tnode = f"boundary:{re.sub(r'[^a-z0-9]+', '_', str(tb).lower()).strip('_')[:40]}"
            self.kg.upsert_node(tnode, "TrustBoundary", str(tb), {})
            self.kg.add_edge(cnode, "CROSSES_BOUNDARY", tnode)
        for ev in (chain.get("evidence_refs") or []):
            evnode = f"ev:{str(ev)[:48]}"
            self.kg.upsert_node(evnode, "Evidence", str(ev)[:64], {})
            self.kg.add_edge(evnode, "SUPPORTS_CHAIN", cnode)
        steps = list(chain.get("steps") or [])
        s1_txt = str(steps[0].get("summary") or "") if len(steps) >= 1 else ""
        s2_txt = str(steps[1].get("summary") or "") if len(steps) >= 2 else ""
        self.kg.upsert_attack_path({
            "path_id": cid,
            "title": str(chain.get("title") or cid),
            "entry_point": (list(chain.get("endpoints") or []) or ["/"])[0],
            "initial_weakness": s1_txt or str(chain.get("title") or ""),
            "subsequent_weakness": s2_txt or str(chain.get("business_impact") or ""),
            "prerequisites": "; ".join(str(p) for p in (chain.get("preconditions") or [])),
            "relationship": "; ".join(str(b) for b in (chain.get("trust_boundaries") or [])),
            "validation_status": str(chain.get("validation_state") or "DISCOVERED"),
            "impact_description": str(chain.get("business_impact") or ""),
            "business_consequence": str(chain.get("business_impact") or ""),
            "attack_path_risk_score": round(float(chain.get("confidence") or 0.0) * 10.0, 2),
            "confidence": str(round(float(chain.get("confidence") or 0.0), 2)),
            "evidence_refs": list(chain.get("evidence_refs") or []),
            "remediation": "Enforce strict authentication, object/function authorization, and least-privilege boundaries across every step in the chain.",
        })


class ChainEvidenceCollector:
    """Collects and normalizes immutable evidence references and provenance for chain steps."""

    def __init__(self, store: AssessmentStateStore, *, run_id: str = ""):
        self.store = store
        self.run_id = run_id

    def collect(
        self,
        *,
        findings: list[dict[str, Any]],
        discoveries: list[dict[str, Any]] | None = None,
        validation_checks: list[dict[str, Any]] | None = None,
    ) -> list[str]:
        refs: list[str] = []
        for f in findings:
            fid = str(f.get("id") or f.get("finding_id") or "")
            for eid in (f.get("evidence_ids") or f.get("evidence_references") or []):
                if str(eid).strip():
                    refs.append(str(eid).strip())
            if fid and not (f.get("evidence_ids") or f.get("evidence_references")):
                refs.append(f"finding_record:{fid}")
        for d in (discoveries or []):
            did = str(d.get("discovery_id") or "")
            if did:
                refs.append(f"discovery:{did}")
            if d.get("evidence_ref"):
                refs.append(f"disc_ev:{did}:{str(d['evidence_ref'])[:80]}")
        for vc in (validation_checks or []):
            if vc.get("evidence_ref"):
                refs.append(str(vc["evidence_ref"]))
        return list(dict.fromkeys(r for r in refs if r))[:40]


class AttackChainAnalyzer:
    """Identifies candidate multi-step attack chains across findings, endpoints, and shared discoveries."""

    def analyze(
        self,
        *,
        findings: list[dict[str, Any]],
        endpoints: list[dict[str, Any]] | None = None,
        discoveries: list[dict[str, Any]] | None = None,
    ) -> list[dict[str, Any]]:
        candidates: list[dict[str, Any]] = []
        seen_sigs: set[str] = set()

        def _norm_chain_ep(ep_val: Any) -> str:
            return normalize_endpoint_identity(ep_val)

        # Combine findings and substantive candidate discoveries into normalized observations
        observations: list[dict[str, Any]] = []
        for idx, f in enumerate(findings):
            fid = str(f.get("id") or f.get("finding_id") or f"OBS-{idx+1}")
            observations.append({
                "id": fid,
                "title": str(f.get("title") or fid),
                "endpoint": _norm_chain_ep(f.get("endpoint") or "/"),
                "component": str(f.get("component") or f.get("category") or "Application"),
                "cwe": str(f.get("cwe") or ""),
                "classification": str(f.get("classification") or f.get("verification_state") or "HYPOTHESIS"),
                "blob": _finding_blob(f),
                "raw": f,
            })
        for d in (discoveries or []):
            if not isinstance(d, dict):
                continue
            did = str(d.get("discovery_id") or "")
            if not did:
                continue
            observations.append({
                "id": did,
                "title": str(d.get("summary") or d.get("discovery_type") or did)[:140],
                "endpoint": _norm_chain_ep(d.get("endpoint") or "/"),
                "component": str(d.get("intended_recipient_name") or d.get("discovery_type") or "SharedDiscovery"),
                "cwe": "",
                "classification": "DISCOVERY",
                "blob": f"{d.get('discovery_type', '')} {d.get('endpoint', '')} {d.get('summary', '')} {d.get('evidence_ref', '')}".lower(),
                "raw": d,
            })

        # 1. Pattern-driven cross-finding correlation (deduplicated per pattern + endpoint set)
        by_ep_sig: dict[str, dict[str, Any]] = {}
        for pat in CHAIN_PATTERNS:
            s1_kws, s2_kws = pat["step_keywords"]
            step1_hits = [o for o in observations if any(k in o["blob"] for k in s1_kws)]
            step2_hits = [o for o in observations if any(k in o["blob"] for k in s2_kws)]
            for o1 in step1_hits:
                for o2 in step2_hits:
                    if o1["id"] == o2["id"]:
                        continue
                    pair_ids = sorted([o1["id"], o2["id"]])
                    eps = sorted({o1["endpoint"], o2["endpoint"]} - {""}) or ["/"]
                    ep_sig = f"{pat['pattern_id']}::{'|'.join(eps)}"
                    if ep_sig in by_ep_sig:
                        existing_c = by_ep_sig[ep_sig]
                        existing_c["related_finding_ids"] = sorted(set(existing_c["related_finding_ids"]) | set(pair_ids))
                        continue
                    sig = f"{pat['pattern_id']}::{'+'.join(pair_ids)}"
                    if sig in seen_sigs:
                        continue
                    seen_sigs.add(sig)
                    cid = f"CHAIN-{hashlib.sha1(ep_sig.encode('utf-8')).hexdigest()[:8].upper()}"
                    comps = sorted({o1["component"], o2["component"]} - {""})
                    cand = {
                        "chain_id": cid,
                        "pattern_id": pat["pattern_id"],
                        "title": pat["title"],
                        "related_finding_ids": pair_ids,
                        "endpoints": eps,
                        "components": comps or ["Application"],
                        "preconditions": list(pat["preconditions"]),
                        "auth_requirements": {
                            "step_1_endpoint": o1["endpoint"],
                            "step_2_endpoint": o2["endpoint"],
                            "requires_account_comparison": "authz" in pat["pattern_id"] or "id_disclosure" in pat["pattern_id"],
                        },
                        "trust_boundaries": list(pat["trust_boundaries"]),
                        "business_impact": pat["business_impact"],
                        # IMPORTANT: Discovered chains NEVER start as CONFIRMED!
                        "validation_state": "DISCOVERED",
                        "independent_verification_state": "PENDING",
                        "confidence": 0.35,
                        "steps": [
                            {"step": 1, "ref_id": o1["id"], "endpoint": o1["endpoint"], "summary": o1["title"][:160], "status": o1["classification"]},
                            {"step": 2, "ref_id": o2["id"], "endpoint": o2["endpoint"], "summary": o2["title"][:160], "status": o2["classification"]},
                        ],
                    }
                    by_ep_sig[ep_sig] = cand
                    candidates.append(cand)

        # 2. Endpoint-relationship-driven correlation (findings touching linked workflow endpoints)
        ep_links: dict[str, set[str]] = {}
        for ep in (endpoints or []):
            p = str(ep.get("url_path") or "/")
            for rel in (ep.get("related_endpoints") or []):
                rp = str(rel).split(" ", 1)[-1].strip()
                if rp:
                    ep_links.setdefault(p, set()).add(rp)
                    ep_links.setdefault(rp, set()).add(p)

        wf_by_ep: dict[str, dict[str, Any]] = {}
        for i in range(len(observations)):
            for j in range(i + 1, len(observations)):
                o1, o2 = observations[i], observations[j]
                if o1["endpoint"] == o2["endpoint"]:
                    continue
                if o2["endpoint"] in ep_links.get(o1["endpoint"], set()):
                    pair_ids = sorted([o1["id"], o2["id"]])
                    eps_sorted = sorted({o1["endpoint"], o2["endpoint"]})
                    wf_ep_sig = f"workflow_link::{'|'.join(eps_sorted)}"
                    if wf_ep_sig in wf_by_ep:
                        wf_by_ep[wf_ep_sig]["related_finding_ids"] = sorted(set(wf_by_ep[wf_ep_sig]["related_finding_ids"]) | set(pair_ids))
                        continue
                    cid = f"CHAIN-{hashlib.sha1(wf_ep_sig.encode('utf-8')).hexdigest()[:8].upper()}"
                    cand_wf = {
                        "chain_id": cid,
                        "pattern_id": "workflow_endpoint_correlation",
                        "title": f"Related Workflow Chain: {eps_sorted[0]} <-> {eps_sorted[1]}",
                        "related_finding_ids": pair_ids,
                        "endpoints": eps_sorted,
                        "components": sorted({o1["component"], o2["component"]} - {""}),
                        "preconditions": [
                            f"Endpoints {eps_sorted[0]} and {eps_sorted[1]} participate in a shared application workflow",
                            "Safe comparative check confirms combined boundary weakness across both endpoints",
                        ],
                        "auth_requirements": {"step_1_endpoint": eps_sorted[0], "step_2_endpoint": eps_sorted[1]},
                        "trust_boundaries": ["Workflow State / Authorization Boundary"],
                        "business_impact": "Combined weakness across linked workflow endpoints requiring end-to-end validation.",
                        "validation_state": "DISCOVERED",
                        "independent_verification_state": "PENDING",
                        "confidence": 0.30,
                        "steps": [
                            {"step": 1, "ref_id": o1["id"], "endpoint": o1["endpoint"], "summary": o1["title"][:160], "status": o1["classification"]},
                            {"step": 2, "ref_id": o2["id"], "endpoint": o2["endpoint"], "summary": o2["title"][:160], "status": o2["classification"]},
                        ],
                    }
                    wf_by_ep[wf_ep_sig] = cand_wf
                    candidates.append(cand_wf)
        return candidates


class ChainValidationEngine:
    """
    Safe, strictly non-destructive, scope-enforced precondition validator.
    Compares unauthenticated vs authorized responses, ownership enforcement, CORS reflection,
    and exposed metadata strictly inside ScopeManifest. Never performs destructive writes.
    """

    def __init__(self, store: AssessmentStateStore, manifest: ScopeManifest, *, run_id: str = ""):
        self.store = store
        self.manifest = manifest
        self.run_id = run_id
        self._probe_cache: dict[tuple[str, tuple[tuple[str, str], ...]], dict[str, Any]] = {}
        self._probe_lock = threading.Lock()
        self._default_timeout: float = 8.0
        self._deadline_monotonic: float | None = None

    def _resolve_url(self, path_or_url: str) -> str:
        return (
            path_or_url
            if path_or_url.startswith(("http://", "https://"))
            else urllib.parse.urljoin(self.manifest.seed_url.rstrip("/") + "/", path_or_url.lstrip("/"))
        )

    def _safe_get(self, path_or_url: str, *, headers: dict[str, str] | None = None, timeout: float | None = None) -> dict[str, Any]:
        if check_emergency_stop(self.store.project_dir):
            return {"ok": False, "blocked": True, "reason": "emergency_stop_active", "status": 0, "headers": {}, "body": ""}
        url = self._resolve_url(path_or_url)
        hdr_key = tuple(sorted((str(k).lower(), str(v)) for k, v in (headers or {}).items()))
        cache_key = (url, hdr_key)
        with self._probe_lock:
            cached = self._probe_cache.get(cache_key)
            if cached is not None:
                return dict(cached)

        cli_t = (os.environ.get("STRIX_CLI_TARGET", "") or getattr(self.manifest, "cli_target", "")).strip()
        if cli_t:
            ok_con, inc = verify_target_consistency(
                cli_t, manifest=self.manifest, observed_target=url,
                component="attack_chain_engine:safe_get", project_dir=self.store.project_dir, run_id=self.run_id,
            )
            if not ok_con:
                res = {"ok": False, "blocked": True, "reason": f"TARGET_SCOPE_MISMATCH:{inc.get('reason')}", "status": 0, "headers": {}, "body": ""}
                with self._probe_lock:
                    self._probe_cache[cache_key] = res
                return dict(res)
        in_sc, why = is_in_scope(url, self.manifest)
        host = urllib.parse.urlparse(url).hostname or ""
        if not in_sc or is_third_party_host(host, self.manifest.primary_domain):
            res = {"ok": False, "blocked": True, "reason": f"out_of_scope:{why}", "status": 0, "headers": {}, "body": ""}
            with self._probe_lock:
                self._probe_cache[cache_key] = res
            return dict(res)

        eff_timeout = float(self._default_timeout if timeout is None else timeout)
        if self._deadline_monotonic is not None:
            remaining = self._deadline_monotonic - time.monotonic()
            if remaining <= 0.15:
                return {
                    "ok": False,
                    "blocked": False,
                    "timed_out_budget": True,
                    "reason": "validation_time_budget_exhausted",
                    "status": 0,
                    "headers": {},
                    "body": "",
                }
            eff_timeout = max(0.3, min(eff_timeout, remaining))

        req = urllib.request.Request(url, method="GET", headers={"User-Agent": "STRIX-Phase3-SafeChainValidator/1.0", **(headers or {})})
        opener = urllib.request.build_opener(ScopeEnforcingRedirectHandler(self.manifest))
        try:
            with opener.open(req, timeout=eff_timeout) as resp:
                body = resp.read(16384).decode("utf-8", errors="ignore")
                hdrs = {k.lower(): v for k, v in resp.headers.items()}
                res = {"ok": True, "blocked": False, "status": int(resp.status), "headers": hdrs, "body": redact_sensitive(body)}
        except urllib.error.HTTPError as he:
            try:
                body = he.read(8192).decode("utf-8", errors="ignore")
            except Exception:
                body = ""
            hdrs = {k.lower(): v for k, v in (he.headers.items() if he.headers else [])}
            res = {"ok": True, "blocked": False, "status": int(he.code), "headers": hdrs, "body": redact_sensitive(body)}
        except Exception as exc:
            res = {"ok": False, "blocked": False, "reason": str(exc)[:160], "status": 0, "headers": {}, "body": ""}

        with self._probe_lock:
            self._probe_cache[cache_key] = res
        return dict(res)

    def prefetch_endpoints(self, endpoints: list[str], *, max_workers: int = 4) -> None:
        """Deduplicate and concurrently prefetch unique in-scope endpoints within the active deadline."""
        unique_eps: list[str] = []
        seen: set[str] = set()
        for ep in endpoints:
            s = str(ep or "").strip()
            if not s or ("{" in s and "}" in s):
                continue
            resolved = self._resolve_url(s)
            if resolved not in seen:
                seen.add(resolved)
                unique_eps.append(s)
        if len(unique_eps) <= 1:
            if unique_eps:
                self._safe_get(unique_eps[0])
            return
        workers = max(1, min(int(max_workers), len(unique_eps), 4))
        with ThreadPoolExecutor(max_workers=workers) as pool:
            futs = [pool.submit(self._safe_get, ep) for ep in unique_eps[:8]]
            wait_budget = None
            if self._deadline_monotonic is not None:
                wait_budget = max(0.2, self._deadline_monotonic - time.monotonic())
            try:
                for _ in as_completed(futs, timeout=wait_budget):
                    pass
            except Exception:
                pass

    def validate_chain_safely(
        self,
        chain: dict[str, Any],
        *,
        allow_live_probes: bool = False,
        auth_headers_a: dict[str, str] | None = None,
        auth_headers_b: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """
        Safely evaluate chain preconditions.
        NOTE: Even if all preconditions pass, validation_state caps at `PARTIALLY_VALIDATED`
        until independent AG-12 verification runs and accepts the chain!
        """
        checks: list[dict[str, Any]] = []
        endpoints = list(chain.get("endpoints") or [])
        pat = str(chain.get("pattern_id") or "")

        if not endpoints:
            return {"validation_state": "INCONCLUSIVE", "confidence": 0.25, "checks": [{"check": "endpoints_present", "passed": False, "detail": "No endpoints associated with chain"}]}

        if not allow_live_probes:
            # Evidence-only precondition readiness review (no fabricated live confirmation)
            has_ev = len(chain.get("evidence_refs") or []) >= 2
            checks.append({
                "check": "evidence_sufficiency_review",
                "passed": has_ev,
                "detail": f"Observed {len(chain.get('evidence_refs') or [])} evidence reference(s); awaiting safe live precondition verification & AG-12 sign-off.",
                "evidence_ref": f"chain_review:{chain.get('chain_id')}",
            })
            return {
                "validation_state": "UNDER_INVESTIGATION" if has_ev else "DISCOVERED",
                "confidence": 0.45 if has_ev else 0.30,
                "checks": checks,
            }

        passed_count = 0
        failed_hard = False
        blocked_any = False
        unreachable_steps = 0

        # Resolve templated endpoints (e.g. /api/v1/account/{id}) to concrete discovered paths from endpoint_inventory
        inv_paths: list[str] = []
        if hasattr(self.store, "get_endpoint_inventory"):
            try:
                inv_rows = self.store.get_endpoint_inventory(project_id=self.manifest.project_id, run_id=self.run_id, limit=200) or []
                inv_paths = [str(r.get("url_path") or "") for r in inv_rows if str(r.get("url_path") or "").startswith("/")]
            except Exception:
                inv_paths = []

        for raw_ep in endpoints[:4]:
            ep = str(raw_ep or "")
            if "{" in ep and "}" in ep and inv_paths:
                pat_ep = "^" + re.sub(r"\\\{[^}]+\\\}", r"[^/]+", re.escape(ep.split("?", 1)[0].rstrip("/").lower())) + "$"
                for cand in inv_paths:
                    if "{" not in cand and re.match(pat_ep, cand.split("?", 1)[0].rstrip("/").lower()):
                        ep = cand
                        break
            r_unauth = self._safe_get(ep)
            if r_unauth.get("blocked"):
                blocked_any = True
                checks.append({"check": f"safe_get:{ep}", "passed": False, "blocked": True, "detail": r_unauth.get("reason", "blocked")})
                continue
            st = int(r_unauth.get("status") or 0)
            body = str(r_unauth.get("body") or "")
            hdrs = r_unauth.get("headers") or {}

            if pat == "cors_and_sensitive_endpoint":
                r_cors = self._safe_get(ep, headers={"Origin": "https://untrusted-qa-origin.invalid"})
                acao = str((r_cors.get("headers") or {}).get("access-control-allow-origin") or "")
                acac = str((r_cors.get("headers") or {}).get("access-control-allow-credentials") or "").lower()
                cors_vuln = (acao == "https://untrusted-qa-origin.invalid" and acac == "true")
                checks.append({
                    "check": f"cors_origin_reflection:{ep}",
                    "passed": cors_vuln,
                    "detail": f"status={r_cors.get('status')}, ACAO={acao!r}, ACAC={acac!r}",
                    "evidence_ref": f"chain_probe:cors:{ep}:http_{r_cors.get('status')}",
                })
                if cors_vuln:
                    passed_count += 1
                else:
                    failed_hard = True
            else:
                # Check whether unauthenticated access returns 200 with sensitive/non-empty data or if 401/403 blocks it
                if st in (401, 403):
                    checks.append({
                        "check": f"access_control_enforced:{ep}",
                        "passed": False,
                        "detail": f"Endpoint properly rejected unauthenticated request with HTTP {st}",
                        "evidence_ref": f"chain_probe:authz:{ep}:http_{st}",
                    })
                    failed_hard = True
                elif st == 200 and len(body.strip()) > 2:
                    # If two authorized accounts provided, safely compare ownership enforcement
                    if auth_headers_a and auth_headers_b:
                        ra = self._safe_get(ep, headers=auth_headers_a)
                        rb = self._safe_get(ep, headers=auth_headers_b)
                        cross_ok = (ra.get("status") == 200 and rb.get("status") == 200 and ra.get("body") == rb.get("body"))
                        checks.append({
                            "check": f"account_ownership_comparison:{ep}",
                            "passed": cross_ok,
                            "detail": f"acctA={ra.get('status')}, acctB={rb.get('status')}, same_resource={cross_ok}",
                            "evidence_ref": f"chain_probe:ownership:{ep}:a{ra.get('status')}_b{rb.get('status')}",
                        })
                        if cross_ok:
                            passed_count += 1
                        else:
                            failed_hard = True
                    else:
                        sensitive_hit = any(k in body.lower() for k in ("debug", "internal_host", "admin", "email", "token", "secret", "feature_flags", "auth_enforced", "role", "password", "basket", "user"))
                        checks.append({
                            "check": f"unauthenticated_sensitive_exposure:{ep}",
                            "passed": sensitive_hit,
                            "detail": f"HTTP 200 (len={len(body)}, sensitive_markers={sensitive_hit}, ct={hdrs.get('content-type', '')})",
                            "evidence_ref": f"chain_probe:exposure:{ep}:http_200_sens_{sensitive_hit}",
                        })
                        if sensitive_hit:
                            passed_count += 1
                        else:
                            failed_hard = True
                else:
                    unreachable_steps += 1
                    checks.append({
                        "check": f"endpoint_reachability:{ep}",
                        "passed": False,
                        "detail": f"HTTP {st} (unreachable/unavailable — insufficient evidence to validate step)",
                        "evidence_ref": f"chain_probe:reach:{ep}:http_{st}",
                    })

        if blocked_any and passed_count == 0:
            return {"validation_state": "INCONCLUSIVE", "confidence": 0.25, "checks": checks}
        if failed_hard and passed_count == 0:
            return {"validation_state": "REJECTED", "confidence": 0.15, "checks": checks}
        # If any required chain step is unreachable (e.g., 503/timeout) and not all steps passed -> INCONCLUSIVE!
        if unreachable_steps > 0 and passed_count < max(1, len(endpoints[:2])):
            return {"validation_state": "INCONCLUSIVE", "confidence": 0.35, "checks": checks}
        if passed_count >= max(1, len(endpoints[:2])) and not failed_hard:
            # Cap at PARTIALLY_VALIDATED until AG-12 independent verification!
            return {"validation_state": "PARTIALLY_VALIDATED", "confidence": 0.72, "checks": checks}
        if passed_count > 0:
            return {"validation_state": "PARTIALLY_VALIDATED", "confidence": 0.55, "checks": checks}
        return {"validation_state": "INCONCLUSIVE", "confidence": 0.30, "checks": checks}


class AttackChainEngine:
    """Authoritative coordinator for STRIX Phase 3 Attack-Chain Intelligence."""

    def __init__(self, store: AssessmentStateStore, manifest: ScopeManifest, *, run_id: str = ""):
        self.store = store
        self.manifest = manifest
        self.proj = store.load_project() or {}
        self.project_id = str(self.proj.get("project_id") or manifest.project_id)
        self.run_id = run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "")
        self.graph = AttackChainGraph(store)
        self.analyzer = AttackChainAnalyzer()
        self.validator = ChainValidationEngine(store, manifest, run_id=self.run_id)
        self.evidence = ChainEvidenceCollector(store, run_id=self.run_id)

    def discover_and_evaluate(
        self,
        *,
        findings: list[dict[str, Any]],
        endpoints: list[dict[str, Any]] | None = None,
        discoveries: list[dict[str, Any]] | None = None,
        allow_live_probes: bool = False,
        auth_headers_a: dict[str, str] | None = None,
        auth_headers_b: dict[str, str] | None = None,
        chain_id: str = "",
        time_budget_sec: float | None = None,
        probe_timeout: float = 8.0,
        force_reprobe: bool = False,
    ) -> list[dict[str, Any]]:
        raw_chains = self.analyzer.analyze(findings=findings, endpoints=endpoints, discoveries=discoveries)
        all_proj_chains = self.store.get_attack_chains(project_id=self.project_id, limit=5000)
        run_ctx = (
            self.store.get_run_lifecycle_context(self.run_id)
            if hasattr(self.store, "get_run_lifecycle_context")
            else {"is_closed": False}
        )
        is_run_closed = bool(run_ctx.get("is_closed", False))
        other_run_cids = {
            c["chain_id"]
            for c in all_proj_chains
            if self.run_id and str(c.get("run_id") or "") and str(c.get("run_id") or "") != self.run_id
        }
        # Avoid primary-key collisions with historical runs in the same project while staying
        # 100% deterministic within the current run.
        for ch in raw_chains:
            orig_cid = str(ch["chain_id"])
            if orig_cid in other_run_cids:
                scoped_key = f"{self.run_id}:{orig_cid}".encode("utf-8")
                ch["chain_id"] = f"CHAIN-{hashlib.sha1(scoped_key).hexdigest()[:8].upper()}"
        existing_map = {
            c["chain_id"]: c
            for c in all_proj_chains
            if (not self.run_id) or str(c.get("run_id") or "") == self.run_id
        }
        target_cid = str(chain_id or "").strip()

        prev_timeout = self.validator._default_timeout
        prev_deadline = self.validator._deadline_monotonic
        self.validator._default_timeout = float(probe_timeout)
        self.validator._deadline_monotonic = (
            (time.monotonic() + float(time_budget_sec))
            if (allow_live_probes and time_budget_sec is not None and float(time_budget_sec) > 0)
            else None
        )
        try:
            # Concurrently prefetch unique endpoints once across all chains requiring live probing
            # so slow targets & shared endpoints never exceed MCP client timeouts.
            if allow_live_probes:
                to_prefetch: list[str] = []
                for ch in raw_chains:
                    if target_cid and ch["chain_id"] != target_cid:
                        continue
                    prev = existing_map.get(ch["chain_id"])
                    if prev and (
                        (prev.get("validation_state") in ("CONFIRMED", "REJECTED") and prev.get("independent_verification_state") in ("ACCEPTED", "REJECTED"))
                        or prev.get("validation_state") == "REJECTED"
                        or (not force_reprobe and not target_cid and prev.get("validation_state") == "PARTIALLY_VALIDATED" and prev.get("independent_verification_state") == "AWAITING_VERIFICATION")
                    ):
                        continue
                    to_prefetch.extend(list(ch.get("endpoints") or [])[:4])
                if to_prefetch:
                    self.validator.prefetch_endpoints(to_prefetch, max_workers=4)

            persisted: list[dict[str, Any]] = []
            to_persist: list[dict[str, Any]] = []
            for ch in raw_chains:
                prev = existing_map.get(ch["chain_id"])
                # Preserve already independently verified/sealed, explicitly REJECTED, or finalized closed-run chains
                if prev and (
                    (prev.get("validation_state") in ("CONFIRMED", "REJECTED") and prev.get("independent_verification_state") in ("ACCEPTED", "REJECTED"))
                    or prev.get("validation_state") == "REJECTED"
                    or (is_run_closed and not allow_live_probes and prev.get("validation_state") == "INCONCLUSIVE" and "[PHASE48_3_CLOSED:" in str(prev.get("verification_notes") or ""))
                ):
                    persisted.append(prev)
                    continue
                # If a specific chain_id was targeted for validate_safe, preserve other chains without re-probing them
                if target_cid and ch["chain_id"] != target_cid:
                    if prev:
                        persisted.append(prev)
                    continue
                # Skip redundant live re-probing of already PARTIALLY_VALIDATED chains awaiting AG-12 verification
                if (
                    allow_live_probes
                    and prev
                    and not force_reprobe
                    and not target_cid
                    and prev.get("validation_state") == "PARTIALLY_VALIDATED"
                    and prev.get("independent_verification_state") == "AWAITING_VERIFICATION"
                ):
                    persisted.append(prev)
                    continue
                rel_findings = [f for f in findings if str(f.get("id") or f.get("finding_id") or "") in ch["related_finding_ids"]]
                rel_discs = [d for d in (discoveries or []) if isinstance(d, dict) and str(d.get("discovery_id") or "") in ch["related_finding_ids"]]
                ch["evidence_refs"] = self.evidence.collect(findings=rel_findings, discoveries=rel_discs)
                val = self.validator.validate_chain_safely(
                    ch,
                    allow_live_probes=allow_live_probes,
                    auth_headers_a=auth_headers_a,
                    auth_headers_b=auth_headers_b,
                )
                prev_st = str((prev or {}).get("validation_state") or "UNDER_INVESTIGATION")
                prev_checks = list((prev or {}).get("validation_checks") or [])
                ch["validation_state"] = val["validation_state"]
                ch["confidence"] = val["confidence"]
                checks_out = list(prev_checks) + list(val["checks"])
                if prev_st != val["validation_state"]:
                    checks_out.append({
                        "event": "lifecycle_transition",
                        "from": prev_st,
                        "to": val["validation_state"],
                        "at": _utc_now(),
                    })
                if val["validation_state"] == "PARTIALLY_VALIDATED":
                    ch["independent_verification_state"] = "AWAITING_VERIFICATION"
                    checks_out.append({
                        "event": "lifecycle_transition",
                        "from": "PARTIALLY_VALIDATED",
                        "to": "AWAITING_VERIFICATION",
                        "at": _utc_now(),
                    })
                ch["validation_checks"] = checks_out
                ch["evidence_refs"] = self.evidence.collect(findings=rel_findings, discoveries=rel_discs, validation_checks=val["checks"])
                ch.update(classify_attack_chain_impact(ch, rel_findings))
                if ch.get("severity_cap_reason"):
                    ch["confidence"] = min(float(ch.get("confidence") or 0.5), 0.55)
                ch["project_id"] = self.project_id
                ch["run_id"] = self.run_id
                ch["seal_sha256"] = compute_chain_seal(ch)
                to_persist.append(ch)
            if to_persist:
                if hasattr(self.store, "upsert_attack_chains_batch"):
                    saved_batch = self.store.upsert_attack_chains_batch(to_persist)
                else:
                    saved_batch = [self.store.upsert_attack_chain(item) for item in to_persist]
                batch_ctx = (
                    self.graph.kg.batch_transaction()
                    if hasattr(self.graph, "kg") and hasattr(self.graph.kg, "batch_transaction")
                    else contextlib.nullcontext()
                )
                with batch_ctx:
                    for saved in saved_batch:
                        self.graph.record_chain(saved)
                persisted.extend(saved_batch)
            return persisted
        finally:
            self.validator._default_timeout = prev_timeout
            self.validator._deadline_monotonic = prev_deadline

    def apply_independent_verification(
        self,
        chain_id: str,
        *,
        verifier_agent: str = "Verification-Team-Lead",
        original_agent: str = "",
        reproduced: bool,
        preconditions_met: bool,
        independent_evidence_refs: list[str],
        verified_endpoints: list[str] | None = None,
        notes: str = "",
        verdict: str = "",
    ) -> dict[str, Any]:
        """
        Enforces the hard Phase 3 / 3.1 invariants (ALL FAIL CLOSED):
          1. ONLY AG-12 independent verification with concrete independent evidence and met preconditions
             may transition a chain to CONFIRMED.
          2. Self-verification (`verifier_agent == original_agent`) is blocked.
          3. Tampered `seal_sha256` on an existing chain fails closed.
          4. A `REJECTED` chain MUST NOT be revived by stale/positive evidence.
          5. When `verified_endpoints` is supplied, every required chain endpoint must match;
             an unrelated successful endpoint MUST NOT satisfy a chain step.
          6. An unreachable endpoint (`HTTP 502/503/504`/timeout) MUST NOT become CONFIRMED.
          7. Idempotent: re-applying identical ACCEPTED verification does not duplicate records.
        """
        chains = self.store.get_attack_chains(project_id=self.project_id, run_id=self.run_id, limit=200)
        ch = next((c for c in chains if c.get("chain_id") == chain_id), None)
        if not ch:
            return {"updated": False, "error": f"chain_id '{chain_id}' not found"}

        # Integrity Check 1: Verify existing chain seal if present (fail closed on tampering!)
        if ch.get("seal_sha256") and not verify_chain_seal(ch):
            return {"updated": False, "error": "chain_seal_integrity_mismatch", "chain": ch}

        # Integrity Check 2: Block self-verification
        orig_norm = str(original_agent or "").strip().lower()
        ver_norm = str(verifier_agent or "Verification-Team-Lead").strip().lower()
        if orig_norm and ver_norm == orig_norm:
            return {"updated": False, "error": "self_verification_blocked", "chain": ch}

        ev_clean = [str(e).strip() for e in (independent_evidence_refs or []) if str(e).strip()]
        v_norm = (verdict or "").upper().strip()
        if not v_norm:
            if reproduced and preconditions_met and ev_clean:
                v_norm = "ACCEPTED"
            elif not reproduced:
                v_norm = "REJECTED"
            else:
                v_norm = "INCONCLUSIVE"

        prev_state = str(ch.get("validation_state") or "DISCOVERED").upper()
        prev_ind_ver = str(ch.get("independent_verification_state") or "PENDING").upper()

        # Integrity Check 3: Rejected chain MUST NOT be revived by stale positive evidence!
        if prev_state == "REJECTED" and v_norm == "ACCEPTED":
            return {
                "updated": False,
                "rejected_transition": True,
                "error": "rejected_chain_cannot_be_revived_by_stale_positive_evidence",
                "chain": ch,
            }

        # Integrity Check 4: Idempotency — already independently finalized with same outcome
        if prev_state == "CONFIRMED" and prev_ind_ver == "ACCEPTED" and v_norm == "ACCEPTED":
            return {"updated": False, "idempotent": True, "chain": ch}
        if prev_state == "REJECTED" and prev_ind_ver == "REJECTED" and v_norm == "REJECTED":
            return {"updated": False, "idempotent": True, "chain": ch}

        # Strict guard: never allow CONFIRMED without reproduction + preconditions + independent evidence
        if v_norm == "ACCEPTED" and (not reproduced or not preconditions_met or not ev_clean):
            v_norm = "INCONCLUSIVE"
            notes = f"[GUARD DOWNGRADED: missing reproduction/preconditions/independent_evidence] {notes}".strip()

        # Integrity Check 5: Unrelated endpoint must NOT satisfy a chain step
        req_eps = [str(e) for e in (ch.get("endpoints") or []) if str(e) and str(e) != "/"][:2]
        if v_norm == "ACCEPTED" and verified_endpoints is not None and req_eps:
            ver_eps_clean = [str(e) for e in verified_endpoints if str(e).strip()]
            missing_eps = [
                re_p for re_p in req_eps
                if not any(_chain_endpoints_compatible(re_p, ve) for ve in ver_eps_clean)
            ]
            if missing_eps:
                v_norm = "INCONCLUSIVE"
                notes = f"[GUARD DOWNGRADED: unrelated_endpoint_missing_chain_steps={','.join(missing_eps)}] {notes}".strip()

        # Integrity Check 6: Unreachable endpoint must NOT become CONFIRMED
        if v_norm == "ACCEPTED":
            has_unreach_check = any(
                str(vc.get("check") or "").startswith("endpoint_reachability:")
                and not vc.get("passed", True)
                for vc in (ch.get("validation_checks") or [])
                if isinstance(vc, dict)
            )
            ev_mentions_unreach = any(
                tok in " ".join(ev_clean + [notes]).lower()
                for tok in ("http_503", "http_502", "http_504", "unreachable", "503 service", "connection refused")
            )
            if ev_mentions_unreach or (prev_state == "INCONCLUSIVE" and has_unreach_check and not verified_endpoints):
                v_norm = "INCONCLUSIVE"
                notes = f"[GUARD DOWNGRADED: unreachable_endpoint_cannot_be_confirmed] {notes}".strip()

        if v_norm == "ACCEPTED":
            new_state = "CONFIRMED"
            new_conf = max(0.88, float(ch.get("confidence") or 0.0))
        elif v_norm == "REJECTED":
            new_state = "REJECTED"
            new_conf = min(0.15, float(ch.get("confidence") or 0.15))
        else:
            new_state = "INCONCLUSIVE"
            new_conf = 0.40

        ch["validation_state"] = new_state
        ch["independent_verification_state"] = v_norm
        ch["verified_by"] = verifier_agent
        ch["verification_notes"] = notes[:500]
        ch["confidence"] = round(new_conf, 3)
        ch["evidence_refs"] = list(dict.fromkeys(list(ch.get("evidence_refs") or []) + ev_clean))
        checks_h = list(ch.get("validation_checks") or [])
        checks_h.append({
            "event": "lifecycle_transition",
            "from": prev_ind_ver if prev_ind_ver == "AWAITING_VERIFICATION" else prev_state,
            "to": new_state,
            "verifier_agent": verifier_agent,
            "at": _utc_now(),
        })
        ch["validation_checks"] = checks_h
        ch.update(classify_attack_chain_impact(ch))
        ch["seal_sha256"] = compute_chain_seal(ch)
        saved = self.store.upsert_attack_chain(ch)
        self.graph.record_chain(saved)

        self.store.record_verification_result({
            "project_id": self.project_id,
            "run_id": self.run_id,
            "target_type": "attack_chain",
            "target_id": chain_id,
            "original_agent": original_agent or "AttackChainAnalyzer",
            "verifier_agent": verifier_agent,
            "verifier_specialist_id": "AG-12",
            "independent_verified": bool(ev_clean),
            "reproduced": bool(reproduced),
            "preconditions_met": bool(preconditions_met),
            "verdict": v_norm,
            "previous_state": prev_state,
            "resulting_state": new_state,
            "independent_evidence_refs": ev_clean,
            "notes": notes[:500],
            "seal_sha256": ch["seal_sha256"],
        })
        return {"updated": True, "chain": saved}

    def assess_missing_preconditions(
        self,
        chain: dict[str, Any],
        *,
        remaining_budget_ratio: float = 1.0,
    ) -> dict[str, Any]:
        """
        Phase 3.1 Steps 1-3: Identify constituent observations, missing preconditions,
        and whether further investigation is valuable under remaining budget.
        """
        missing: list[str] = []
        rel_fids = list(chain.get("related_finding_ids") or [])
        ev_refs = list(chain.get("evidence_refs") or [])
        eps = list(chain.get("endpoints") or [])
        checks = list(chain.get("validation_checks") or [])
        ind_ver = str(chain.get("independent_verification_state") or "PENDING").upper()

        if len(rel_fids) < 2:
            missing.append("fewer_than_2_constituent_observations")
        if not eps:
            missing.append("no_concrete_endpoints_identified")
        if len(ev_refs) < 2:
            missing.append("insufficient_constituent_evidence_refs")
        has_live_probe = any(str(vc.get("evidence_ref") or "").startswith("chain_probe:") for vc in checks)
        if not has_live_probe:
            missing.append("safe_relationship_validation_not_yet_executed")
        if ind_ver not in ("ACCEPTED", "REJECTED"):
            missing.append("independent_ag12_verification_pending")

        # Value score: higher when endpoints & observations exist and budget allows verification
        val_score = 0.0
        if len(rel_fids) >= 2 and eps:
            val_score += 0.45
        if len(ev_refs) >= 2:
            val_score += 0.25
        if any(vc.get("passed") for vc in checks):
            val_score += 0.25
        if remaining_budget_ratio < 0.08:
            val_score *= 0.2

        pat = str(chain.get("pattern_id") or "")
        rec_spec = "AG-12" if has_live_probe else (
            "AG-08" if "authz" in pat or "id_disclosure" in pat else (
                "AG-07" if "auth_weakness" in pat else (
                    "AG-06" if "cors" in pat else "AG-04"
                )
            )
        )
        return {
            "chain_id": chain.get("chain_id", ""),
            "constituent_observations": rel_fids,
            "missing_preconditions": missing,
            "investigation_value_score": round(min(1.0, val_score), 3),
            "additional_investigation_valuable": bool(val_score >= 0.40 and remaining_budget_ratio >= 0.08 and len(eps) > 0),
            "recommended_specialist_id": rec_spec,
        }

    def build_chain_verification_package(self, chain: dict[str, Any]) -> dict[str, Any]:
        """Concise independent verification package for AG-12 (omits conclusion so AG-12 verifies independently)."""
        cid = str(chain.get("chain_id") or "")
        eps = list(chain.get("endpoints") or [])
        preconds = list(chain.get("preconditions") or [])
        return {
            "chain_id": cid,
            "title": str(chain.get("title") or cid)[:140],
            "endpoints_to_verify": eps[:4],
            "related_finding_ids": list(chain.get("related_finding_ids") or [])[:6],
            "preconditions_to_check": preconds[:4],
            "trust_boundaries": list(chain.get("trust_boundaries") or [])[:3],
            "current_state": str(chain.get("validation_state") or "PARTIALLY_VALIDATED"),
            "verification_instruction": (
                f"Independently probe {', '.join(eps[:3])} on {self.manifest.seed_url} using curl/python3 "
                f"to check whether all preconditions hold. Then call strix_manage_attack_chains("
                f"action='verify_independently', chain_id='{cid}', reproduced=..., preconditions_met=..., "
                f"independent_evidence_refs=['AG12-...'], notes='...')."
            ),
        }

    def advance_chain_lifecycle(
        self,
        chain_id: str,
        *,
        allow_live_probes: bool = True,
        remaining_budget_ratio: float = 1.0,
        auth_headers_a: dict[str, str] | None = None,
        auth_headers_b: dict[str, str] | None = None,
        queue_ag12_task: bool = True,
        time_budget_sec: float | None = None,
        probe_timeout: float = 8.0,
    ) -> dict[str, Any]:
        """
        Phase 3.1 8-Step Attack-Chain Progression:
          1-3. Assess constituent observations, missing preconditions & value
          4-6. Safe non-destructive validation of relationship & preconditions
               * Disproved -> REJECTED
               * Insufficient evidence / blocked / missing endpoints -> INCONCLUSIVE
               * All preconditions safely validated -> PARTIALLY_VALIDATED
          7. Queue concise AG-12 independent verification task (never auto-CONFIRMED!)
        """
        chains = self.store.get_attack_chains(project_id=self.project_id, run_id=self.run_id, limit=200)
        ch = next((c for c in chains if c.get("chain_id") == chain_id), None)
        if not ch:
            return {"updated": False, "error": f"chain_id '{chain_id}' not found"}

        # Already finalized by AG-12 OR explicitly REJECTED -> preserve immutable decision
        if (
            (ch.get("validation_state") in ("CONFIRMED", "REJECTED") and str(ch.get("independent_verification_state") or "").upper() in ("ACCEPTED", "REJECTED"))
            or ch.get("validation_state") == "REJECTED"
        ):
            return {"updated": False, "chain": ch, "reason": "already_independently_finalized"}

        assessment = self.assess_missing_preconditions(ch, remaining_budget_ratio=remaining_budget_ratio)

        # Insufficient constituent observations or evidence -> INCONCLUSIVE honestly
        if "fewer_than_2_constituent_observations" in assessment["missing_preconditions"] or "no_concrete_endpoints_identified" in assessment["missing_preconditions"] or "insufficient_constituent_evidence_refs" in assessment["missing_preconditions"]:
            ch["validation_state"] = "INCONCLUSIVE"
            ch["confidence"] = 0.25
            ch["verification_notes"] = f"Insufficient constituent evidence/observations: {', '.join(assessment['missing_preconditions'])}"
            ch["seal_sha256"] = compute_chain_seal(ch)
            saved = self.store.upsert_attack_chain(ch)
            self.graph.record_chain(saved)
            return {"updated": True, "chain": saved, "assessment": assessment, "ag12_verification_package": None}

        if not assessment["additional_investigation_valuable"]:
            ch["validation_state"] = "INCONCLUSIVE"
            ch["verification_notes"] = "Stopped: remaining budget or expected value below threshold for chain validation."
            ch["seal_sha256"] = compute_chain_seal(ch)
            saved = self.store.upsert_attack_chain(ch)
            self.graph.record_chain(saved)
            return {"updated": True, "chain": saved, "assessment": assessment, "ag12_verification_package": None}

        prev_st_adv = str(ch.get("validation_state") or "UNDER_INVESTIGATION")
        prev_checks_adv = list(ch.get("validation_checks") or [])
        prev_t_adv = self.validator._default_timeout
        prev_dl_adv = self.validator._deadline_monotonic
        self.validator._default_timeout = float(probe_timeout)
        self.validator._deadline_monotonic = (
            (time.monotonic() + float(time_budget_sec))
            if (allow_live_probes and time_budget_sec is not None and float(time_budget_sec) > 0)
            else None
        )
        try:
            if allow_live_probes:
                self.validator.prefetch_endpoints(list(ch.get("endpoints") or [])[:4], max_workers=4)
            val = self.validator.validate_chain_safely(
                ch,
                allow_live_probes=allow_live_probes,
                auth_headers_a=auth_headers_a,
                auth_headers_b=auth_headers_b,
            )
        finally:
            self.validator._default_timeout = prev_t_adv
            self.validator._deadline_monotonic = prev_dl_adv
        ch["validation_state"] = val["validation_state"]
        ch["confidence"] = val["confidence"]
        checks_adv = prev_checks_adv + list(val["checks"])
        if prev_st_adv != val["validation_state"]:
            checks_adv.append({
                "event": "lifecycle_transition",
                "from": prev_st_adv,
                "to": val["validation_state"],
                "at": _utc_now(),
            })
        if val["validation_state"] == "PARTIALLY_VALIDATED":
            ch["independent_verification_state"] = "AWAITING_VERIFICATION"
            checks_adv.append({
                "event": "lifecycle_transition",
                "from": "PARTIALLY_VALIDATED",
                "to": "AWAITING_VERIFICATION",
                "at": _utc_now(),
            })
        ch["validation_checks"] = checks_adv
        ch["evidence_refs"] = self.evidence.collect(findings=[], discoveries=[], validation_checks=val["checks"]) + list(ch.get("evidence_refs") or [])
        ch["evidence_refs"] = list(dict.fromkeys(ch["evidence_refs"]))[:40]
        ch.update(classify_attack_chain_impact(ch))
        ch["seal_sha256"] = compute_chain_seal(ch)
        saved = self.store.upsert_attack_chain(ch)
        self.graph.record_chain(saved)

        ag12_pkg = None
        if saved["validation_state"] == "PARTIALLY_VALIDATED":
            ag12_pkg = self.build_chain_verification_package(saved)
            if queue_ag12_task and hasattr(self.store, "upsert_tool_investigation_task"):
                self.store.upsert_tool_investigation_task({
                    "task_id": f"INV-VER-{saved['chain_id'][-6:]}",
                    "project_id": self.project_id,
                    "run_id": self.run_id,
                    "agent": "Verification-Team-Lead",
                    "assigned_specialist_id": "AG-12",
                    "task_type": "verification",
                    "title": f"AG-12 Verify Chain {saved['chain_id']}: {saved['title'][:90]}",
                    "hypothesis": saved.get("business_impact", ""),
                    "target": self.manifest.seed_url,
                    "target_origin": self.manifest.seed_url,
                    "authorized_scope_reference": f"ScopeManifest:{self.project_id}:{self.run_id}",
                    "endpoint": (saved.get("endpoints") or ["/"])[0],
                    "methodology_id": "independent_verification",
                    "methodology_ids": ["independent_verification"],
                    "priority": 98,
                    "related_finding_ids": list(saved.get("related_finding_ids") or []),
                    "status": "assigned",
                    "assignment_reason": f"Chain {saved['chain_id']} passed safe validation (PARTIALLY_VALIDATED); AG-12 independent reproduction required before CONFIRMED.",
                    "dedup_key": f"ag12_chain:{self.project_id}:{self.run_id}:{saved['chain_id']}",
                })
        return {"updated": True, "chain": saved, "assessment": assessment, "ag12_verification_package": ag12_pkg}

    def finalize_run_attack_chains(
        self,
        *,
        terminal_run_status: str = "",
        run_status: str = "",
        interrupted: bool = False,
        rejected_finding_ids: set[str] | None = None,
    ) -> dict[str, Any]:
        """
        Phase 4.8.3 Truthful Run-Closure Attack-Chain Reconciliation:
          - Preserves 100% of historical candidate chain rows and evidence references.
          - Never initiates live probes or auto-confirms a chain merely because its constituent findings are confirmed.
          - Transitions open `DISCOVERED`, `UNDER_INVESTIGATION`, and unverified `PARTIALLY_VALIDATED` chains on closed runs
            to `REJECTED` (if a constituent finding was independently rejected) or `INCONCLUSIVE` with an explicit auditable
            `closure_classification` (`INTERRUPTED` | `NOT_EVALUATED` | `INCONCLUSIVE`).
          - Idempotent across repeated calls.
        """
        eff_arg_st = terminal_run_status or run_status
        run_ctx = (
            self.store.get_run_lifecycle_context(self.run_id)
            if hasattr(self.store, "get_run_lifecycle_context")
            else {"is_live": False, "is_closed": True, "terminal_kind": "completed", "status": eff_arg_st or "completed"}
        )
        eff_st = str(eff_arg_st or run_ctx.get("status") or "").strip().lower()
        live_states = {"running", "executing", "active", "in_progress", "started"}
        if not eff_arg_st and not interrupted and (bool(run_ctx.get("is_live")) or eff_st in live_states):
            return {"skipped_live_run": True, "updated": 0, "rejected": 0, "not_evaluated": 0, "closed_not_evaluated": 0, "interrupted": 0, "inconclusive": 0, "unchanged": 0}

        interrupted_states = {
            "interrupted", "interrupted_stale_reconciled", "timed_out", "timeout",
            "failed", "error", "stopped", "cancelled", "stale", "aborted",
        }
        is_interrupted = bool(interrupted) or (eff_st in interrupted_states) or (str(run_ctx.get("terminal_kind") or "") == "interrupted")

        rej_fids = set(rejected_finding_ids or set())
        if not rej_fids:
            if hasattr(self.store, "iter_verification_records_batches"):
                for vbatch in self.store.iter_verification_records_batches(
                    project_id=self.project_id, run_id=self.run_id, target_type="finding", batch_size=500
                ):
                    for vr in vbatch:
                        if str(vr.get("verdict") or "").upper() == "REJECTED":
                            tid = str(vr.get("target_id") or "").strip()
                            if tid:
                                rej_fids.add(tid)
            elif hasattr(self.store, "get_verification_records"):
                for vr in self.store.get_verification_records(project_id=self.project_id, run_id=self.run_id, limit=5000):
                    if vr.get("target_type") == "finding" and str(vr.get("verdict") or "").upper() == "REJECTED":
                        tid = str(vr.get("target_id") or "").strip()
                        if tid:
                            rej_fids.add(tid)

        if hasattr(self.store, "iter_attack_chains_batches"):
            chain_batches = self.store.iter_attack_chains_batches(project_id=self.project_id, run_id=self.run_id, batch_size=500)
        else:
            chain_batches = iter([self.store.get_attack_chains(project_id=self.project_id, run_id=self.run_id, limit=5000)])

        updated = 0
        rej_cnt = 0
        not_eval_cnt = 0
        intr_cnt = 0
        inc_cnt = 0
        unchanged = 0
        now_ts = _utc_now()

        for chains in chain_batches:
            batch_updates: list[dict[str, Any]] = []
            for ch in chains:
                cur_vs = str(ch.get("validation_state") or "DISCOVERED").upper()
                cur_iv = str(ch.get("independent_verification_state") or "PENDING").upper()
                notes_cur = str(ch.get("verification_notes") or "")

                # Never promote or overwrite valid independently ACCEPTED chains; demote any unsealed CONFIRMED claim lacking ACCEPTED independent verification
                if cur_vs == "CONFIRMED" and cur_iv == "ACCEPTED" and bool(ch.get("verified_by")):
                    unchanged += 1
                    continue
                if cur_vs == "REJECTED":
                    unchanged += 1
                    continue
                if cur_vs == "INCONCLUSIVE" and "[PHASE48_3_CLOSED:" in notes_cur:
                    unchanged += 1
                    continue

                rel_ids = {str(x) for x in (ch.get("related_finding_ids") or []) if x}
                checks_list = list(ch.get("validation_checks") or [])
                non_trans_checks = [
                    ck for ck in checks_list
                    if isinstance(ck, dict) and ck.get("event") != "lifecycle_transition"
                ]
                only_passive_review = (not non_trans_checks) or all(
                    str(ck.get("check") or "") == "evidence_sufficiency_review"
                    for ck in non_trans_checks
                )

                if rel_ids and (rel_ids & rej_fids):
                    new_vs = "REJECTED"
                    closure_cls = "REJECTED"
                    hit_rej = sorted(rel_ids & rej_fids)[0]
                    note_msg = f"[PHASE48_3_CLOSED:REJECTED] Constituent finding {hit_rej} independently rejected as false positive."
                    rej_cnt += 1
                elif is_interrupted:
                    new_vs = "INCONCLUSIVE"
                    closure_cls = "INTERRUPTED"
                    note_msg = f"[PHASE48_3_CLOSED:INTERRUPTED] Run {self.run_id} terminated ({eff_st or 'interrupted'}) before independent chain relationship validation."
                    intr_cnt += 1
                elif cur_vs == "DISCOVERED" or only_passive_review:
                    new_vs = "INCONCLUSIVE"
                    closure_cls = "NOT_EVALUATED"
                    note_msg = f"[PHASE48_3_CLOSED:NOT_EVALUATED] Candidate relationship closed without chain-level live evaluation or independent AG-12 verification."
                    not_eval_cnt += 1
                else:
                    new_vs = "INCONCLUSIVE"
                    closure_cls = "INCONCLUSIVE"
                    note_msg = f"[PHASE48_3_CLOSED:INCONCLUSIVE] Partial chain checks completed without independent AG-12 relationship confirmation."
                    inc_cnt += 1

                upd = dict(ch)
                upd["validation_state"] = new_vs
                if cur_iv in ("PENDING", "AWAITING_VERIFICATION") and new_vs != "REJECTED":
                    upd["independent_verification_state"] = "NOT_VERIFIED"
                checks_list.append({
                    "event": "lifecycle_transition",
                    "from": cur_vs,
                    "to": new_vs,
                    "closure_classification": closure_cls,
                    "reason": note_msg,
                    "at": now_ts,
                })
                upd["validation_checks"] = checks_list
                upd["verification_notes"] = f"{notes_cur} | {note_msg}".strip(" |")[:600] if notes_cur else note_msg[:600]
                upd.update(classify_attack_chain_impact(upd))
                upd["seal_sha256"] = compute_chain_seal(upd)
                batch_updates.append(upd)
                updated += 1
            if batch_updates:
                if hasattr(self.store, "upsert_attack_chains_batch"):
                    self.store.upsert_attack_chains_batch(batch_updates)
                else:
                    for item in batch_updates:
                        self.store.upsert_attack_chain(item)

        return {
            "skipped_live_run": False,
            "updated": updated,
            "rejected": rej_cnt,
            "not_evaluated": not_eval_cnt,
            "closed_not_evaluated": not_eval_cnt,
            "interrupted": intr_cnt,
            "inconclusive": inc_cnt,
            "unchanged": unchanged,
        }

    def get_snapshot(self, *, limit: int = 100, offset: int = 0, summary_only: bool = False) -> dict[str, Any]:
        run_ctx = (
            self.store.get_run_lifecycle_context(self.run_id)
            if hasattr(self.store, "get_run_lifecycle_context")
            else {"is_live": True, "is_closed": False, "terminal_kind": "active", "status": "running"}
        )
        is_run_live = bool(run_ctx.get("is_live", True))

        # Collect active running task targets/findings when run is live (strictly requires status in running/executing/in_progress)
        active_task_eps: set[str] = set()
        active_task_fids: set[str] = set()
        if is_run_live:
            if hasattr(self.store, "iter_tool_investigation_tasks_batches"):
                t_batches = self.store.iter_tool_investigation_tasks_batches(
                    project_id=self.project_id, run_id=self.run_id, batch_size=500
                )
            elif hasattr(self.store, "get_tool_investigation_tasks"):
                t_batches = iter([self.store.get_tool_investigation_tasks(project_id=self.project_id, run_id=self.run_id, limit=2000)])
            else:
                t_batches = iter([])
            for tbatch in t_batches:
                for t in tbatch:
                    if str(t.get("status") or "").strip().lower() in ("running", "executing", "in_progress"):
                        tgt_s = str(t.get("target") or t.get("endpoint") or "").strip()
                        if tgt_s:
                            norm_t = normalize_endpoint_identity(tgt_s)
                            active_task_eps.add(norm_t)
                            active_task_eps.add(norm_t.split(" ", 1)[-1].split("?", 1)[0])
                        for rf in (t.get("related_finding_ids") or []):
                            if str(rf).strip():
                                active_task_fids.add(str(rf).strip())

        # Stream ALL attack_chains rows in bounded 500-row pages (zero 5,000-row ceiling; bounded peak memory)
        state_rank = {
            "CONFIRMED": 6,
            "REJECTED": 5,
            "PARTIALLY_VALIDATED": 4,
            "INCONCLUSIVE": 3,
            "UNDER_INVESTIGATION": 2,
            "DISCOVERED": 1,
        }
        raw_count = 0
        dedup_order: list[tuple[str, tuple[str, ...], tuple[str, ...]]] = []
        dedup_rank: dict[tuple[str, tuple[str, ...], tuple[str, ...]], int] = {}
        # Keep full chain dicts ONLY up to needed page window + lightweight accounting summary per unique signature
        dedup_summary: dict[tuple[str, tuple[str, ...], tuple[str, ...]], dict[str, Any]] = {}

        def _ingest_batch(c_batch: list[dict[str, Any]], *, only_unscoped: bool = False) -> None:
            nonlocal raw_count
            for c in c_batch:
                if only_unscoped and str(c.get("run_id") or "").strip():
                    continue
                raw_count += 1
                norm_eps = tuple(sorted({
                    normalize_endpoint_identity(e)
                    for e in (c.get("endpoints") or [])
                }))
                rel_fids = tuple(sorted(str(x) for x in (c.get("related_finding_ids") or []) if x))
                sig = (str(c.get("title") or "").strip().lower(), norm_eps, rel_fids)
                cur_r = state_rank.get(str(c.get("validation_state") or "DISCOVERED").upper(), 0)
                if sig not in dedup_rank:
                    dedup_order.append(sig)
                    dedup_rank[sig] = cur_r
                    dedup_summary[sig] = dict(c)
                elif cur_r > dedup_rank[sig]:
                    dedup_rank[sig] = cur_r
                    dedup_summary[sig] = dict(c)

        _used_light_scan = False
        if hasattr(self.store, "iter_attack_chains_batches"):
            try:
                for batch in self.store.iter_attack_chains_batches(
                    project_id=self.project_id,
                    run_id=self.run_id,
                    batch_size=500,
                    include_heavy_details=False,
                ):
                    _used_light_scan = True
                    _ingest_batch(batch)
                if raw_count == 0 and self.run_id:
                    for batch in self.store.iter_attack_chains_batches(
                        project_id=self.project_id,
                        batch_size=500,
                        include_heavy_details=False,
                    ):
                        _used_light_scan = True
                        _ingest_batch(batch, only_unscoped=True)
            except TypeError:
                for batch in self.store.iter_attack_chains_batches(project_id=self.project_id, run_id=self.run_id, batch_size=500):
                    _ingest_batch(batch)
                if raw_count == 0 and self.run_id:
                    for batch in self.store.iter_attack_chains_batches(project_id=self.project_id, batch_size=500):
                        _ingest_batch(batch, only_unscoped=True)
        else:
            _ingest_batch(self.store.get_attack_chains(project_id=self.project_id, run_id=self.run_id, limit=5000))
            if raw_count == 0 and self.run_id:
                _ingest_batch(self.store.get_attack_chains(project_id=self.project_id, limit=5000), only_unscoped=True)

        total_unique = len(dedup_order)
        dup_suppressed = max(0, raw_count - total_unique)

        counts = {s: 0 for s in CHAIN_STATES}
        closure_subcounts = {"NOT_EVALUATED": 0, "INTERRUPTED": 0, "INCONCLUSIVE": 0}
        established_cnt = 0
        candidate_cnt = 0
        unprobed_candidate_cnt = 0
        active_inv = 0
        chains_with_ev = 0
        indep_ver_cnt = 0

        eff_off = max(0, int(offset or 0))
        eff_lim = 0 if summary_only else max(1, min(500, int(limit or 100)))
        page_chains: list[dict[str, Any]] = []

        for idx, sig in enumerate(dedup_order):
            c = dedup_summary[sig]
            st = str(c.get("validation_state") or "DISCOVERED").upper()
            ind_st = str(c.get("independent_verification_state") or "PENDING").upper()
            notes_s = str(c.get("verification_notes") or "")
            # Fail-closed relationship integrity: CONFIRMED requires independent ACCEPTED relationship verification
            if st == "CONFIRMED" and ind_st != "ACCEPTED":
                st = "INCONCLUSIVE" if not is_run_live else "PARTIALLY_VALIDATED"
                c["validation_state"] = st
            # Never report active UNDER_INVESTIGATION on a closed run even prior to DB reconciliation
            if not is_run_live and st in ("UNDER_INVESTIGATION", "DISCOVERED", "PARTIALLY_VALIDATED"):
                st = "INCONCLUSIVE"
                c["validation_state"] = "INCONCLUSIVE"
                c["closure_classification"] = (
                    "INTERRUPTED" if str(run_ctx.get("terminal_kind") or "") == "interrupted" else "NOT_EVALUATED"
                )
            elif "[PHASE48_3_CLOSED:INTERRUPTED]" in notes_s:
                c["closure_classification"] = "INTERRUPTED"
            elif "[PHASE48_3_CLOSED:NOT_EVALUATED]" in notes_s:
                c["closure_classification"] = "NOT_EVALUATED"
            elif st == "INCONCLUSIVE":
                c["closure_classification"] = "INCONCLUSIVE"

            if c.get("closure_classification") in closure_subcounts:
                closure_subcounts[c["closure_classification"]] += 1

            is_established = (st == "CONFIRMED" and ind_st == "ACCEPTED")
            has_active_exec = is_run_live and chain_has_active_execution_evidence(
                c,
                active_task_endpoints=active_task_eps,
                active_task_finding_ids=active_task_fids,
            )
            c["has_active_execution_evidence"] = has_active_exec
            c["relationship_type_status"] = (
                "independently_established" if is_established
                else ("active_investigation" if has_active_exec else "candidate_relationship")
            )
            if is_established:
                established_cnt += 1
            elif st != "REJECTED":
                candidate_cnt += 1
                if has_active_exec:
                    active_inv += 1
                elif is_run_live:
                    unprobed_candidate_cnt += 1

            if c.get("evidence_refs"):
                chains_with_ev += 1
            if ind_st in ("ACCEPTED", "REJECTED"):
                indep_ver_cnt += 1

            counts[st] = counts.get(st, 0) + 1
            if not summary_only and eff_off <= idx < (eff_off + eff_lim):
                page_chains.append(c)

        if page_chains and _used_light_scan and hasattr(self.store, "get_attack_chain_details_by_ids"):
            try:
                details_map = self.store.get_attack_chain_details_by_ids([str(pc.get("chain_id") or "") for pc in page_chains])
                for pc in page_chains:
                    det = details_map.get(str(pc.get("chain_id") or ""))
                    if det:
                        pc["steps"] = det.get("steps", pc.get("steps", []))
                        pc["validation_checks"] = det.get("validation_checks", pc.get("validation_checks", []))
            except Exception:
                pass

        closed_inconc = counts["INCONCLUSIVE"] if not is_run_live else 0

        return {
            "project_id": self.project_id,
            "run_id": self.run_id,
            "run_status": run_ctx.get("status", "unknown"),
            "is_run_live": is_run_live,
            "raw_records_count": raw_count,
            "raw_historical_chain_rows": raw_count,
            "duplicate_records_suppressed": dup_suppressed,
            "duplicate_rows_suppressed_in_reporting": dup_suppressed,
            "total_chains": total_unique,
            "pagination": {
                "limit": eff_lim,
                "offset": eff_off,
                "returned": len(page_chains),
                "total_unique": total_unique,
                "has_more": (eff_off + len(page_chains)) < total_unique,
            },
            "state_counts": counts,
            "closure_subcounts": closure_subcounts,
            "closure_substate_counts": {
                "not_evaluated": closure_subcounts["NOT_EVALUATED"],
                "interrupted": closure_subcounts["INTERRUPTED"],
                "inconclusive": closure_subcounts["INCONCLUSIVE"],
                "rejected": counts["REJECTED"],
                "confirmed": counts["CONFIRMED"],
            },
            "discovered": counts["DISCOVERED"],
            "under_investigation": counts["UNDER_INVESTIGATION"],
            "partially_validated": counts["PARTIALLY_VALIDATED"],
            "confirmed": counts["CONFIRMED"],
            "rejected": counts["REJECTED"],
            "inconclusive": counts["INCONCLUSIVE"],
            "not_evaluated": closure_subcounts["NOT_EVALUATED"],
            "interrupted": closure_subcounts["INTERRUPTED"],
            "active_investigations": active_inv,
            "unprobed_candidate_chains": unprobed_candidate_cnt,
            "closed_inconclusive_investigations": closed_inconc,
            "candidate_relationships": candidate_cnt,
            "independently_established_relationships": established_cnt,
            "chains_with_evidence": chains_with_ev,
            "independently_verified": indep_ver_cnt,
            "chains": page_chains,
        }
