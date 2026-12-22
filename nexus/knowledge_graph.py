#!/usr/bin/env python3
"""
STRIX NEXUS — Persistent Enterprise Knowledge Graph (SQLite-backed, isolated per engagement).

Entities:
  Domain, IP, Application, Service, Endpoint, Technology, Identity, Role,
  Resource, Vulnerability, Hypothesis, Evidence, AttackPath, Remediation

Relationships:
  HOSTS, USES, CONNECTS_TO, AUTHENTICATES, AUTHORIZES, EXPOSES,
  AFFECTS, VALIDATES, DEPENDS_ON, MITIGATED_BY
"""

from __future__ import annotations

import contextlib
import json
import sqlite3
from pathlib import Path
from typing import Any, Iterator

from enterprise.state import utc_now

HYPOTHESIS_LIFECYCLE_STATES: tuple[str, ...] = (
    "untested_hypothesis",
    "active_investigation",
    "evidence_observed",
    "supported_conclusion",
    "disproved_hypothesis",
    "inconclusive_hypothesis",
    "interrupted_investigation",
)

TASK_LIFECYCLE_STATES: tuple[str, ...] = (
    "planned",
    "assigned",
    "running",
    "completed_with_documented_outcome",
    "cancelled",
    "interrupted",
    "blocked",
    "not_executed",
    "unknown",
)


def classify_hypothesis_lifecycle(
    row: dict[str, Any],
    *,
    is_project_live: bool = False,
    run_terminal_kind: str = "completed",
) -> str:
    """
    Phase 4.8.3 Canonical 7-State Hypothesis Lifecycle Classifier.
    Never infers proof/disproof from agent completion alone, and never reports stale Unresolved
    rows on closed projects as active_investigation.
    """
    st_raw = str((row or {}).get("status") or "Unresolved").strip()
    st_low = st_raw.lower()

    supp_raw = (row or {}).get("supporting")
    if supp_raw is None and (row or {}).get("supporting_json"):
        try:
            supp_raw = json.loads(str(row.get("supporting_json") or "[]"))
        except Exception:
            supp_raw = []
    contra_raw = (row or {}).get("contradicting")
    if contra_raw is None and (row or {}).get("contradicting_json"):
        try:
            contra_raw = json.loads(str(row.get("contradicting_json") or "[]"))
        except Exception:
            contra_raw = []
    supp_real = [str(x) for x in (supp_raw if isinstance(supp_raw, list) else []) if x and not str(x).startswith("[phase48_")]
    contra_real = [str(x) for x in (contra_raw if isinstance(contra_raw, list) else []) if x and not str(x).startswith("[phase48_")]

    if st_low == "confirmed (verified evidence)" or (st_low.startswith("supported") and "verified" in st_low):
        return "supported_conclusion"
    if st_low.startswith("refuted") or st_low.startswith("disproved"):
        return "disproved_hypothesis"
    if "interrupted" in st_low or "timed out" in st_low or "timed_out" in st_low:
        return "interrupted_investigation"
    if st_low.startswith("untested"):
        return "untested_hypothesis"
    if st_low.startswith("evidence observed"):
        return "evidence_observed"
    if "contradictory" in st_low or st_low.startswith("inconclusive") or st_low.startswith("needs ") or st_low == "superseded duplicate":
        return "inconclusive_hypothesis"
    if st_low == "awaiting independent verification":
        if is_project_live:
            return "evidence_observed" if supp_real else "active_investigation"
        return "evidence_observed" if supp_real else "inconclusive_hypothesis"
    if st_low in ("unresolved", "active", "active investigation", "under investigation", "investigating", "testing", "pending", "open"):
        if is_project_live:
            return "active_investigation"
        if supp_real and contra_real:
            return "inconclusive_hypothesis"
        if run_terminal_kind == "interrupted":
            return "interrupted_investigation"
        if supp_real:
            return "evidence_observed"
        return "untested_hypothesis"
    return "inconclusive_hypothesis"


def task_has_documented_supporting_records(task: dict[str, Any]) -> bool:
    """Return True only when a task record carries verifiable supporting execution/outcome evidence."""
    if not isinstance(task, dict):
        return False
    for list_k in ("evidence_references", "findings_discovered"):
        val = task.get(list_k)
        if val is None and task.get(f"{list_k}_json"):
            try:
                val = json.loads(str(task.get(f"{list_k}_json") or "[]"))
            except Exception:
                val = []
        if isinstance(val, list) and any(str(x).strip() for x in val):
            return True
    if str(task.get("parent_exec_id") or "").strip():
        return True
    out_txt = f"{task.get('result_summary') or ''} {task.get('outcome') or ''}".strip()
    if len(out_txt) >= 10 and not out_txt.lower().startswith(("planned complementary", "none", "n/a", "pending")):
        return True
    return False


def classify_task_lifecycle(
    task: dict[str, Any],
    *,
    is_run_live: bool = False,
    run_terminal_kind: str = "completed",
) -> str:
    """
    Phase 4.8.3 Canonical 9-State Investigation Task Lifecycle Classifier:
      planned | assigned | running | completed_with_documented_outcome |
      cancelled | interrupted | blocked | not_executed | unknown
    Never displays stale assigned/planned/running rows on closed runs as active work,
    and requires supporting records before counting a task as completed_with_documented_outcome.
    """
    if not isinstance(task, dict):
        return "unknown"
    st = str(task.get("status") or "").strip().lower()
    out_low = f"{task.get('result_summary') or ''} {task.get('outcome') or ''}".lower()

    if st == "blocked" or ("blocked" in out_low and st in ("failed", "cancelled", "skipped")):
        return "blocked"
    if st == "not_executed":
        return "not_executed"
    if st in ("interrupted", "timed_out", "timeout"):
        return "interrupted"
    if st == "cancelled":
        return "cancelled"
    if st in ("completed", "completed_with_documented_outcome", "verified", "done"):
        return "completed_with_documented_outcome" if task_has_documented_supporting_records(task) else "unknown"
    if st in ("failed", "error"):
        if any(k in out_low for k in ("scope", "forbidden", "blocked", "emergency", "missing tool", "auth")):
            return "blocked"
        return "interrupted"
    if st in ("running", "executing", "in_progress"):
        return "running" if is_run_live else "interrupted"
    if st in ("assigned", "dispatched"):
        if is_run_live:
            return "assigned"
        if run_terminal_kind == "blocked":
            return "blocked"
        if run_terminal_kind == "interrupted" or bool(task.get("started_at")):
            return "interrupted"
        return "not_executed"
    if st in ("planned", "queued", "queued_for_native", "planned_by_native"):
        if is_run_live:
            return "planned"
        return "blocked" if run_terminal_kind == "blocked" else "not_executed"
    return "unknown"

VALID_ENTITY_TYPES = {
    "Domain", "Subdomain", "IP", "Application", "Component", "Service", "Endpoint",
    "Parameter", "Technology", "Identity", "Role", "Group", "Permission", "CredentialRef",
    "TrustBoundary", "SecurityControl", "ResearchSource", "Resource", "Vulnerability",
    "Hypothesis", "Evidence", "FollowUpTest", "AttackPath", "Remediation",
    # Dual-source cybersecurity knowledge entities (RedStack Vault + HackTricks)
    "KnowledgeRecord", "Procedure", "Technique", "Tool", "CommandRef", "Platform",
    "RootCause", "Methodology", "AttackChain",
}

VALID_RELATIONS = {
    "HOSTS", "HAS_SUBDOMAIN", "USES", "CONNECTS_TO", "AUTHENTICATES", "AUTHORIZES",
    "HAS_ROLE", "MEMBER_OF", "HAS_PERMISSION", "CROSSES_BOUNDARY", "EXPOSES",
    "ACCEPTS_PARAM", "AFFECTS", "VALIDATES", "DEPENDS_ON", "MITIGATED_BY",
    "TRIGGERED_FOLLOWUP", "DISCOVERED", "CORRELATES_WITH", "BELONGS_TO_COMPONENT",
    "CHAINS_TO", "INFORMED_BY", "MAPS_TO_METHODOLOGY",
    # Dual-source cybersecurity knowledge & cross-source correlation relations
    "HAS_ROOT_CAUSE", "REQUIRES_PREREQUISITE", "USES_METHODOLOGY", "VERIFIED_BY",
    "IMPLEMENTS_TECHNIQUE", "MAPS_TO_ATTCK", "USES_TOOL", "REFERENCES_COMMAND",
    "APPLIES_TO_PLATFORM", "SAME_AS", "RELATED_TO", "ALTERNATIVE_METHOD",
    "EXTENDS", "CONFLICTS_WITH", "SUPERSEDES", "DOCUMENTED_BY",
    "SUPPORTED_BY_KNOWLEDGE",
}

EPISTEMIC_EDGE_TYPES = ("OBSERVED", "INFERRED", "HYPOTHETICAL", "VERIFIED_IMPACT")
RELATIONSHIP_PROVENANCE_CLASSES = (
    "source_documented",
    "imported",
    "inferred_by_strix",
    "confirmed_through_independent_evidence",
)


class KnowledgeGraph:
    def __init__(self, db_path: Any):
        self.db_path = Path(db_path.db_path if hasattr(db_path, "db_path") else db_path)
        self._batch_conn: sqlite3.Connection | None = None
        self._init_tables()

    @contextlib.contextmanager
    def batch_transaction(self) -> Iterator[sqlite3.Connection]:
        if self._batch_conn is not None:
            yield self._batch_conn
            return
        c = sqlite3.connect(str(self.db_path), timeout=30.0)
        c.row_factory = sqlite3.Row
        self._batch_conn = c
        try:
            with c:
                yield c
        finally:
            self._batch_conn = None
            c.close()

    @contextlib.contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        if self._batch_conn is not None:
            yield self._batch_conn
            return
        c = sqlite3.connect(str(self.db_path), timeout=15.0)
        c.row_factory = sqlite3.Row
        try:
            with c:
                yield c
        finally:
            c.close()

    def _init_tables(self) -> None:
        with self._conn() as c:
            c.executescript(
                """
                CREATE TABLE IF NOT EXISTS kg_nodes (
                    node_id TEXT PRIMARY KEY,
                    entity_type TEXT NOT NULL,
                    label TEXT NOT NULL,
                    properties_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS kg_edges (
                    edge_id TEXT PRIMARY KEY,
                    source_id TEXT NOT NULL,
                    relation TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    properties_json TEXT NOT NULL,
                    created_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS nexus_decisions (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    step_phase TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    observation TEXT NOT NULL,
                    understanding TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    rationale TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS nexus_hypotheses (
                    hypothesis_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    security_concept TEXT NOT NULL,
                    endpoint TEXT NOT NULL,
                    trust_boundary TEXT NOT NULL,
                    supporting_json TEXT NOT NULL,
                    contradicting_json TEXT NOT NULL,
                    confidence TEXT NOT NULL,
                    potential_impact TEXT NOT NULL,
                    prerequisites TEXT NOT NULL,
                    safe_validation_method TEXT NOT NULL,
                    required_accounts TEXT NOT NULL,
                    fp_criteria TEXT NOT NULL,
                    remediation_hint TEXT NOT NULL,
                    status TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                CREATE TABLE IF NOT EXISTS nexus_attack_paths (
                    path_id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    entry_point TEXT NOT NULL,
                    initial_weakness TEXT NOT NULL,
                    subsequent_weakness TEXT NOT NULL,
                    prerequisites TEXT NOT NULL,
                    relationship TEXT NOT NULL,
                    validation_status TEXT NOT NULL,
                    impact_description TEXT NOT NULL,
                    business_consequence TEXT NOT NULL,
                    attack_path_risk_score REAL NOT NULL,
                    confidence TEXT NOT NULL,
                    evidence_refs_json TEXT NOT NULL,
                    remediation TEXT NOT NULL,
                    updated_at TEXT NOT NULL
                );
                """
            )

    def upsert_node(self, node_id: str, entity_type: str, label: str, properties: dict[str, Any] | None = None) -> str:
        etype = entity_type if entity_type in VALID_ENTITY_TYPES else "Resource"
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO kg_nodes (node_id, entity_type, label, properties_json, updated_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(node_id) DO UPDATE SET
                    label=excluded.label,
                    properties_json=excluded.properties_json,
                    updated_at=excluded.updated_at
                """,
                (node_id, etype, label[:160], json.dumps(properties or {}, default=str), utc_now()),
            )
        return node_id

    def add_edge(self, source_id: str, relation: str, target_id: str, properties: dict[str, Any] | None = None) -> str:
        rel = relation if relation in VALID_RELATIONS else "DEPENDS_ON"
        eid = f"{source_id}--{rel}-->{target_id}"
        with self._conn() as c:
            c.execute(
                """
                INSERT OR REPLACE INTO kg_edges (edge_id, source_id, relation, target_id, properties_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (eid, source_id, rel, target_id, json.dumps(properties or {}, default=str), utc_now()),
            )
        return eid

    def record_decision(self, step_phase: str, agent_name: str, observation: str, understanding: str, decision: str, rationale: str) -> None:
        with self._conn() as c:
            c.execute(
                """
                INSERT INTO nexus_decisions (step_phase, agent_name, observation, understanding, decision, rationale, timestamp)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (step_phase, agent_name, observation[:500], understanding[:500], decision[:300], rationale[:500], utc_now()),
            )

    def upsert_hypothesis(self, h: dict[str, Any]) -> None:
        title_norm = str(h.get("title") or "").strip()
        ep_norm = str(h.get("endpoint") or "").strip()
        new_status = str(h.get("status") or "Unresolved").strip()
        with self._conn() as c:
            existing = c.execute(
                """
                SELECT hypothesis_id, status, supporting_json, contradicting_json
                FROM nexus_hypotheses
                WHERE lower(trim(title)) = lower(?) AND lower(trim(endpoint)) = lower(?)
                ORDER BY updated_at DESC LIMIT 1
                """,
                (title_norm, ep_norm),
            ).fetchone()
            target_hid = h["hypothesis_id"]
            supp_list = list(h.get("supporting") or [])
            contra_list = list(h.get("contradicting") or [])
            eff_status = new_status
            if existing is not None and existing["hypothesis_id"] != target_hid:
                # Deduplicate same (title, endpoint) within project while preserving historical evidence
                target_hid = existing["hypothesis_id"]
                try:
                    prev_s = json.loads(existing["supporting_json"] or "[]")
                    if isinstance(prev_s, list):
                        supp_list = list(dict.fromkeys([str(x) for x in (prev_s + supp_list) if str(x).strip()]))
                except Exception:
                    pass
                try:
                    prev_c = json.loads(existing["contradicting_json"] or "[]")
                    if isinstance(prev_c, list):
                        contra_list = list(dict.fromkeys([str(x) for x in (prev_c + contra_list) if str(x).strip()]))
                except Exception:
                    pass
                if new_status == "Unresolved" and existing["status"] not in ("Unresolved", ""):
                    eff_status = existing["status"]

            c.execute(
                """
                INSERT INTO nexus_hypotheses (
                    hypothesis_id, title, security_concept, endpoint, trust_boundary,
                    supporting_json, contradicting_json, confidence, potential_impact,
                    prerequisites, safe_validation_method, required_accounts, fp_criteria,
                    remediation_hint, status, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(hypothesis_id) DO UPDATE SET
                    supporting_json=excluded.supporting_json,
                    contradicting_json=excluded.contradicting_json,
                    confidence=excluded.confidence,
                    status=excluded.status,
                    updated_at=excluded.updated_at
                """,
                (
                    target_hid,
                    title_norm,
                    str(h.get("security_concept") or h.get("concept") or "general"),
                    ep_norm,
                    str(h.get("trust_boundary") or "client_to_server"),
                    json.dumps(supp_list), json.dumps(contra_list),
                    h.get("confidence", "Medium"), h.get("potential_impact", ""), h.get("prerequisites", ""),
                    h.get("safe_validation_method", ""), h.get("required_accounts", "Controlled test accounts"),
                    h.get("fp_criteria", ""), h.get("remediation_hint", ""), eff_status, utc_now(),
                ),
            )

    def reconcile_hypotheses_lifecycle(
        self,
        *,
        terminal_run_status: str = "",
        allow_when_running: bool = False,
        upgrade_legacy_inconclusive: bool = False,
    ) -> dict[str, Any]:
        """
        Phase 4.8.3 — Conservative, evidence-backed 7-state hypothesis lifecycle reconciliation.
        - Never deletes historical rows or overwrites provenance.
        - Never infers proof/disproof from agent session completion alone.
        - Distinguishes duplicates, missing dual-account prerequisites, interrupted/timed-out runs,
          untested hypotheses, observed unverified evidence, contradictory evidence, supported conclusions,
          and disproved hypotheses.
        """
        import re as _re
        now_ts = utc_now()
        summary: dict[str, Any] = {
            "total_rows": 0,
            "skipped_active_run": False,
            "duplicates_marked": 0,
            "evidence_associated": 0,
            "confirmed_verified": 0,
            "refuted_verified": 0,
            "evidence_observed_marked": 0,
            "untested_marked": 0,
            "contradictory_marked": 0,
            "dual_account_gated": 0,
            "interrupted_marked": 0,
            "timed_out_marked": 0,
            "inconclusive_marked": 0,
            "unverified_confirmed_demoted": 0,
            "unchanged": 0,
        }
        _CONCEPT_KEYWORDS = (
            ("xss", ("xss", "cross-site scripting", "cwe-79")),
            ("sqli", ("sql injection", "sqli", "nosql", "ssti", "cwe-89", "cwe-943")),
            ("idor", ("idor", "bola", "bfla", "object ownership", "cwe-639", "cwe-284", "cwe-862")),
            ("jwt_auth", ("jwt", "oidc", "oauth", "cookie", "session", "authentication", "cwe-287", "cwe-347")),
            ("cors_headers", ("cors", "csp", "security header", "stack trace", "cwe-942", "cwe-16")),
            ("dir_exposure", ("directory listing", "confidential file", "ftp", "exposed", "cwe-548", "cwe-200", "cwe-538")),
            ("metrics_docs", ("metrics", "swagger", "openapi", "api-docs", "configuration", "cwe-200")),
            ("traversal_upload", ("path traversal", "arbitrary file", "file upload", "lfi", "cwe-22", "cwe-434")),
            ("biz_logic", ("quantity", "price", "coupon", "workflow", "race", "cwe-840", "cwe-20")),
            ("ssrf", ("ssrf", "server-side request", "cwe-918")),
        )
        with self._conn() as c:
            tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
            if "nexus_hypotheses" not in tables:
                return summary

            run_statuses: set[str] = set()
            if "assessment_runs" in tables:
                run_statuses = {
                    str(r[0] or "").strip().lower()
                    for r in c.execute("SELECT status FROM assessment_runs").fetchall()
                    if r[0]
                }
            if terminal_run_status:
                run_statuses.add(terminal_run_status.strip().lower())
            if "running" in run_statuses and not allow_when_running:
                summary["skipped_active_run"] = True
                return summary

            rows = [dict(r) for r in c.execute("SELECT * FROM nexus_hypotheses ORDER BY updated_at DESC, hypothesis_id ASC").fetchall()]
            summary["total_rows"] = len(rows)
            if not rows:
                return summary

            # Load project findings (`finding_lifecycle` + `run_findings`) & `verification_records`
            findings: list[dict[str, Any]] = []
            if "finding_lifecycle" in tables:
                fcols = {x[1] for x in c.execute("PRAGMA table_info(finding_lifecycle)").fetchall()}
                if fcols:
                    findings.extend(dict(r) for r in c.execute("SELECT * FROM finding_lifecycle").fetchall())
            if "run_findings" in tables:
                rfcols = {x[1] for x in c.execute("PRAGMA table_info(run_findings)").fetchall()}
                if rfcols:
                    findings.extend(dict(r) for r in c.execute("SELECT * FROM run_findings").fetchall())

            verified_fids: set[str] = set()
            rejected_fids: set[str] = set()
            if "verification_records" in tables:
                vcols = {x[1] for x in c.execute("PRAGMA table_info(verification_records)").fetchall()}
                id_field = "target_id" if "target_id" in vcols else ("finding_id" if "finding_id" in vcols else "")
                ver_col = "verdict" if "verdict" in vcols else ("status" if "status" in vcols else "")
                if id_field:
                    for vr in c.execute("SELECT * FROM verification_records").fetchall():
                        vd = dict(vr)
                        if "target_type" in vcols and str(vd.get("target_type") or "finding") != "finding":
                            continue
                        fid_v = str(vd.get(id_field) or "").strip()
                        if not fid_v:
                            continue
                        v_val = str(vd.get(ver_col) or "").upper()
                        ind_ok = bool(vd.get("independent_verified", True)) if "independent_verified" in vcols else True
                        has_s = bool(vd.get("seal_sha256") or vd.get("seal") or vd.get("integrity_hash"))
                        if v_val in ("ACCEPTED", "CONFIRMED", "VERIFIED", "PASS", "VALID") and ind_ok and has_s:
                            verified_fids.add(fid_v)
                        elif v_val == "REJECTED" and ind_ok:
                            rejected_fids.add(fid_v)

            ev_ids_sample: list[str] = []
            if "evidence_records" in tables:
                ecols = [x[1] for x in c.execute("PRAGMA table_info(evidence_records)").fetchall()]
                id_c = "evidence_id" if "evidence_id" in ecols else ecols[0]
                ev_ids_sample = [str(r[0]) for r in c.execute(f"SELECT [{id_c}] FROM evidence_records LIMIT 25").fetchall() if r[0]]
            if not ev_ids_sample and "run_findings" in tables:
                ev_ids_sample = [
                    str(r[0]) for r in c.execute("SELECT evidence_ref FROM run_findings WHERE COALESCE(evidence_ref,'') != '' LIMIT 25").fetchall() if r[0]
                ]

            tested_ep_paths: set[str] = set()
            has_activity_tables = False
            if "endpoint_inventory" in tables:
                has_activity_tables = True
                for er in c.execute("SELECT url_path, testing_status FROM endpoint_inventory").fetchall():
                    if str(er[1] or "").lower() not in ("", "untested"):
                        tested_ep_paths.add(str(er[0] or "/").split("?", 1)[0].strip().lower())
            if "tool_investigation_tasks" in tables:
                has_activity_tables = True
                for tr in c.execute("SELECT endpoint, status FROM tool_investigation_tasks").fetchall():
                    if str(tr[1] or "").lower() in ("completed", "verified"):
                        tested_ep_paths.add(str(tr[0] or "/").split("?", 1)[0].strip().lower())
            for f_it in findings:
                fep_s = str(f_it.get("endpoint") or f_it.get("affected_asset") or "").split("?", 1)[0].strip().lower()
                if fep_s:
                    tested_ep_paths.add(fep_s)

            # Group by (normalized title, normalized endpoint) to identify duplicates cleanly
            canonical_by_key: dict[tuple[str, str], str] = {}
            for r in rows:
                k = (str(r.get("title") or "").strip().lower(), str(r.get("endpoint") or "").strip().lower())
                if k not in canonical_by_key:
                    canonical_by_key[k] = r["hypothesis_id"]
                elif r.get("status") not in ("Unresolved", "Superseded Duplicate"):
                    canonical_by_key[k] = r["hypothesis_id"]

            for r in rows:
                hid = r["hypothesis_id"]
                cur_st = str(r.get("status") or "Unresolved").strip()
                k = (str(r.get("title") or "").strip().lower(), str(r.get("endpoint") or "").strip().lower())
                try:
                    supp = json.loads(r.get("supporting_json") or "[]")
                    if not isinstance(supp, list):
                        supp = [str(supp)]
                except Exception:
                    supp = []
                try:
                    contra = json.loads(r.get("contradicting_json") or "[]")
                    if not isinstance(contra, list):
                        contra = [str(contra)]
                except Exception:
                    contra = []

                hyp_txt_low = f"{r.get('security_concept','')} {r.get('title','')}".lower()
                hyp_cwes = set(m.upper() for m in _re.findall(r"CWE-\d+", hyp_txt_low, _re.I))
                hyp_families = [
                    kws for _, kws in _CONCEPT_KEYWORDS
                    if any(kw in hyp_txt_low for kw in kws)
                ]
                hyp_ep = str(r.get("endpoint") or "").split("?", 1)[0].strip().lower()

                matched_confirmed_fid = ""
                matched_refuted_fid = ""
                matched_observed_fid = ""
                for f in findings:
                    f_blob_up = json.dumps(f, default=str).upper()
                    f_blob_low = f_blob_up.lower()
                    f_ep = str(f.get("endpoint") or f.get("affected_asset") or f.get("url") or "").split("?", 1)[0].strip().lower()
                    ep_ok = (not hyp_ep or hyp_ep == "/" or (f_ep and (hyp_ep in f_ep or f_ep in hyp_ep)))
                    cwe_ok = bool(hyp_cwes) and any(cw in f_blob_up for cw in hyp_cwes)
                    fam_ok = (not hyp_cwes) and bool(hyp_families) and any(
                        any(kw in f_blob_low for kw in fam_kws) for fam_kws in hyp_families
                    )
                    if not (ep_ok and (cwe_ok or fam_ok)):
                        continue
                    fid = str(f.get("finding_id") or f.get("id") or "")
                    fst = str(f.get("lifecycle_state") or f.get("classification") or f.get("state") or f.get("status") or "").upper()
                    has_legacy_seal = bool(f.get("verification_seal") or "SV=2" in f_blob_up)
                    is_indep_conf = bool((fid and fid in verified_fids) or (fst == "CONFIRMED" and has_legacy_seal))
                    is_refuted = bool((fid and fid in rejected_fids) or fst in ("FALSE POSITIVE", "FALSE_POSITIVE", "NOT CONFIRMED", "NOT_CONFIRMED", "REJECTED"))
                    if is_indep_conf and (ev_ids_sample or f.get("evidence_ref")):
                        matched_confirmed_fid = fid
                    elif is_refuted:
                        matched_refuted_fid = fid
                    elif fid and not matched_observed_fid:
                        matched_observed_fid = fid

                # 1. Demote any historical "Confirmed*" row that lacks verified finding/evidence backing FOR THIS HYPOTHESIS
                if cur_st.lower().startswith("confirmed"):
                    has_ev_tag = any("finding:" in str(x) or "evidence:" in str(x) or "verified" in str(x).lower() for x in supp)
                    if not has_ev_tag and not matched_confirmed_fid:
                        new_st = "Awaiting Independent Verification"
                        supp.append(f"[phase48_1_reconciled: demoted_unverified_confirmed_from={cur_st} at {now_ts}]")
                        c.execute(
                            "UPDATE nexus_hypotheses SET status=?, supporting_json=?, updated_at=? WHERE hypothesis_id=?",
                            (new_st, json.dumps(supp), now_ts, hid),
                        )
                        summary["unverified_confirmed_demoted"] += 1
                        continue

                already_p483 = any("[phase48_3_reconciled:" in str(x) for x in (supp + contra))
                open_nonterminal_hyps = {
                    "unresolved", "testing", "under investigation", "investigating",
                    "active", "active investigation", "untested", "pending", "open",
                }
                eligible_legacy_upgrade = (
                    upgrade_legacy_inconclusive
                    and not already_p483
                    and cur_st in ("Inconclusive — Insufficient Evidence", "Awaiting Independent Verification")
                )
                if cur_st.lower() not in open_nonterminal_hyps and not eligible_legacy_upgrade:
                    summary["unchanged"] += 1
                    continue

                # 2. Mark redundant duplicate clones while keeping canonical row & provenance
                if canonical_by_key.get(k) != hid:
                    supp.append(f"[phase48_1_reconciled: superseded_duplicate_of={canonical_by_key[k]} at {now_ts}]")
                    c.execute(
                        "UPDATE nexus_hypotheses SET status=?, supporting_json=?, updated_at=? WHERE hypothesis_id=?",
                        ("Superseded Duplicate", json.dumps(supp), now_ts, hid),
                    )
                    summary["duplicates_marked"] += 1
                    continue

                # Contradictory evidence (both confirmatory and refuting evidence observed) -> Inconclusive
                real_supp = [x for x in supp if x and not str(x).startswith("[phase48_")]
                real_contra = [x for x in contra if x and not str(x).startswith("[phase48_")]
                if (matched_confirmed_fid or matched_observed_fid or real_supp) and (matched_refuted_fid or real_contra):
                    supp.append(f"[phase48_3_reconciled: contradictory_evidence_observed at {now_ts}]")
                    c.execute(
                        "UPDATE nexus_hypotheses SET status=?, supporting_json=?, updated_at=? WHERE hypothesis_id=?",
                        ("Inconclusive — Contradictory Evidence", json.dumps(list(dict.fromkeys(supp))), now_ts, hid),
                    )
                    summary["contradictory_marked"] += 1
                    summary["inconclusive_marked"] += 1
                    continue

                if matched_confirmed_fid:
                    supp.append(f"finding:{matched_confirmed_fid}")
                    if ev_ids_sample:
                        supp.append(f"evidence:{ev_ids_sample[0]}")
                    supp.append(f"[phase48_3_reconciled: confirmed_via_verified_finding at {now_ts}]")
                    c.execute(
                        "UPDATE nexus_hypotheses SET status=?, supporting_json=?, updated_at=? WHERE hypothesis_id=?",
                        ("Confirmed (Verified Evidence)", json.dumps(list(dict.fromkeys(supp))), now_ts, hid),
                    )
                    summary["confirmed_verified"] += 1
                    summary["evidence_associated"] += 1
                    continue

                if matched_refuted_fid:
                    contra.append(f"finding:{matched_refuted_fid}")
                    contra.append(f"[phase48_3_reconciled: refuted_via_finding_lifecycle at {now_ts}]")
                    c.execute(
                        "UPDATE nexus_hypotheses SET status=?, contradicting_json=?, updated_at=? WHERE hypothesis_id=?",
                        ("Refuted (Verified Counter-Evidence)", json.dumps(list(dict.fromkeys(contra))), now_ts, hid),
                    )
                    summary["refuted_verified"] += 1
                    summary["evidence_associated"] += 1
                    continue

                req_acc = f"{r.get('required_accounts','')} {r.get('prerequisites','')}".lower()
                if any(tok in req_acc for tok in ("two ", "dual", "second account", "user a and user b", "multi-role")):
                    supp.append(f"[phase48_3_reconciled: gated_missing_dual_account_prerequisite at {now_ts}]")
                    c.execute(
                        "UPDATE nexus_hypotheses SET status=?, supporting_json=?, updated_at=? WHERE hypothesis_id=?",
                        ("Needs Controlled Dual-Account Test", json.dumps(supp), now_ts, hid),
                    )
                    summary["dual_account_gated"] += 1
                    continue

                if matched_observed_fid or (real_supp and not real_contra):
                    if matched_observed_fid:
                        supp.append(f"candidate_finding:{matched_observed_fid}")
                    supp.append(f"[phase48_3_reconciled: unverified_evidence_observed at {now_ts}]")
                    c.execute(
                        "UPDATE nexus_hypotheses SET status=?, supporting_json=?, updated_at=? WHERE hypothesis_id=?",
                        ("Evidence Observed — Unverified", json.dumps(list(dict.fromkeys(supp))), now_ts, hid),
                    )
                    summary["evidence_observed_marked"] += 1
                    summary["evidence_associated"] += 1
                    continue

                # 4. Honest terminal state based on project assessment_runs completion vs interruption/timeout vs untested surface
                if "completed" in run_statuses:
                    ep_was_tested = (not hyp_ep) or hyp_ep == "/" or any(
                        (hyp_ep in tp or tp in hyp_ep) for tp in tested_ep_paths if tp and tp != "/"
                    )
                    real_supp = [x for x in supp if not str(x).startswith("[phase48_")]
                    if has_activity_tables and hyp_ep and hyp_ep != "/" and not ep_was_tested and not real_supp and not real_contra:
                        new_st = "Untested — Not Evaluated"
                        reason_tag = "completed_without_testing_target_endpoint"
                        summary["untested_marked"] += 1
                    else:
                        new_st = "Inconclusive — Insufficient Evidence"
                        reason_tag = "completed_without_sufficient_confirmatory_or_refuting_evidence"
                        summary["inconclusive_marked"] += 1
                elif run_statuses and run_statuses <= {"timed_out"}:
                    new_st = "Unresolved — Assessment Timed Out"
                    reason_tag = "assessment_timed_out_before_hypothesis_validation"
                    summary["timed_out_marked"] += 1
                elif run_statuses and (run_statuses & {"interrupted", "interrupted_stale_reconciled", "failed", "cancelled"}):
                    new_st = "Unresolved — Assessment Interrupted"
                    reason_tag = "assessment_interrupted_before_hypothesis_validation"
                    summary["interrupted_marked"] += 1
                else:
                    new_st = "Inconclusive — Insufficient Evidence"
                    reason_tag = "legacy_session_closed_without_sufficient_evidence"
                    summary["inconclusive_marked"] += 1

                supp.append(f"[phase48_3_reconciled: {reason_tag} at {now_ts}]")
                c.execute(
                    "UPDATE nexus_hypotheses SET status=?, supporting_json=?, updated_at=? WHERE hypothesis_id=?",
                    (new_st, json.dumps(supp), now_ts, hid),
                )
        return summary

    def upsert_attack_path(self, ap: dict[str, Any]) -> None:
        with self._conn() as c:
            c.execute(
                """
                INSERT OR REPLACE INTO nexus_attack_paths (
                    path_id, title, entry_point, initial_weakness, subsequent_weakness,
                    prerequisites, relationship, validation_status, impact_description,
                    business_consequence, attack_path_risk_score, confidence,
                    evidence_refs_json, remediation, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    ap["path_id"], ap["title"], ap["entry_point"], ap["initial_weakness"],
                    ap["subsequent_weakness"], ap["prerequisites"], ap["relationship"],
                    ap["validation_status"], ap["impact_description"], ap["business_consequence"],
                    float(ap.get("attack_path_risk_score", 0.0)), ap.get("confidence", "Medium"),
                    json.dumps(ap.get("evidence_refs") or []), ap["remediation"], utc_now(),
                ),
            )

    def export_graph(self) -> dict[str, Any]:
        with self._conn() as c:
            nodes = [
                {**dict(r), "properties": json.loads(r["properties_json"])}
                for r in c.execute("SELECT * FROM kg_nodes ORDER BY entity_type, node_id").fetchall()
            ]
            edges = [
                {**dict(r), "properties": json.loads(r["properties_json"])}
                for r in c.execute("SELECT * FROM kg_edges ORDER BY relation, source_id").fetchall()
            ]
        return {"node_count": len(nodes), "edge_count": len(edges), "nodes": nodes, "edges": edges}

    def get_decisions(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            return [dict(r) for r in c.execute("SELECT * FROM nexus_decisions ORDER BY id ASC").fetchall()]

    def get_hypotheses(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            out = []
            for r in c.execute("SELECT * FROM nexus_hypotheses ORDER BY hypothesis_id ASC").fetchall():
                d = dict(r)
                d["supporting"] = json.loads(d["supporting_json"])
                d["contradicting"] = json.loads(d["contradicting_json"])
                out.append(d)
            return out

    def get_attack_paths(self) -> list[dict[str, Any]]:
        with self._conn() as c:
            out = []
            for r in c.execute("SELECT * FROM nexus_attack_paths ORDER BY attack_path_risk_score DESC").fetchall():
                d = dict(r)
                d["evidence_refs"] = json.loads(d["evidence_refs_json"])
                out.append(d)
            return out

    def add_typed_edge(
        self,
        source_id: str,
        relation: str,
        target_id: str,
        *,
        epistemic_type: str = "OBSERVED",
        confidence: float = 0.7,
        provenance: str = "",
        engagement_specific: bool = True,
        disproved: bool = False,
        stale: bool = False,
        extra: dict[str, Any] | None = None,
    ) -> str:
        """
        Record a provenance-backed, temporally tracked graph edge distinguishing:
          OBSERVED | INFERRED | HYPOTHETICAL | VERIFIED_IMPACT.
        Preserves `first_seen` across updates and never silently overwrites disproof history.
        """
        rel = relation if relation in VALID_RELATIONS else "DEPENDS_ON"
        etype = epistemic_type if epistemic_type in EPISTEMIC_EDGE_TYPES else "INFERRED"
        eid = f"{source_id}--{rel}-->{target_id}"
        now = utc_now()
        first_seen = now
        with self._conn() as c:
            prev = c.execute("SELECT properties_json FROM kg_edges WHERE edge_id=?", (eid,)).fetchone()
            if prev and prev["properties_json"]:
                try:
                    pd = json.loads(prev["properties_json"])
                    first_seen = str(pd.get("first_seen") or now)
                except Exception:
                    pass
            props = dict(extra or {})
            props.update({
                "epistemic_type": etype,
                "confidence": round(max(0.0, min(1.0, float(confidence))), 3),
                "provenance": str(provenance or ""),
                "engagement_specific": bool(engagement_specific),
                "disproved": bool(disproved),
                "stale": bool(stale),
                "first_seen": first_seen,
                "last_seen": now,
            })
            c.execute(
                """
                INSERT OR REPLACE INTO kg_edges (edge_id, source_id, relation, target_id, properties_json, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (eid, source_id, rel, target_id, json.dumps(props, default=str), now),
            )
        return eid

    @staticmethod
    def score_attack_path(
        *,
        evidence_strength: float,
        unverified_assumptions: int,
        required_privilege_level: str = "none",
        exploit_prerequisites_met: bool = True,
        potential_impact: float = 0.7,
        reachability: float = 0.8,
        reproducibility: float = 0.7,
        testing_risk: float = 0.2,
        verified_links: int = 0,
        total_links: int = 2,
    ) -> dict[str, Any]:
        """
        Grounded, auditable multi-factor attack-path scorer.
        Strictly favors strong evidence and FEWER unverified assumptions;
        NEVER promotes an inferred/unverified path into a confirmed finding.
        """
        priv_factor = {"none": 1.0, "low": 0.85, "user": 0.8, "elevated": 0.55, "admin": 0.35}.get(
            str(required_privilege_level or "none").lower(), 0.75
        )
        ev_s = max(0.0, min(1.0, float(evidence_strength)))
        imp = max(0.0, min(1.0, float(potential_impact)))
        reach = max(0.0, min(1.0, float(reachability)))
        repro = max(0.0, min(1.0, float(reproducibility)))
        risk_pen = max(0.0, min(1.0, float(testing_risk)))
        assump_pen = min(0.55, 0.15 * max(0, int(unverified_assumptions)))
        prereq_factor = 1.0 if exploit_prerequisites_met else 0.5

        raw_score = (
            (32.0 * ev_s)
            + (22.0 * imp)
            + (15.0 * reach)
            + (12.0 * repro)
            + (10.0 * priv_factor)
            + (9.0 * prereq_factor)
            - (35.0 * assump_pen)
            - (15.0 * risk_pen)
        )
        score = round(max(0.0, min(100.0, raw_score)), 2)

        all_verified = total_links > 0 and verified_links >= total_links and unverified_assumptions == 0
        epistemic_status = (
            "VERIFIED_SECURITY_IMPACT" if all_verified
            else ("PARTIALLY_VERIFIED_CHAIN" if verified_links > 0 else "HYPOTHETICAL_ATTACK_PATH")
        )
        return {
            "score": score,
            "epistemic_status": epistemic_status,
            "confirmed_finding": False,  # Requires explicit AG-12 independent chain verification
            "factors": {
                "evidence_strength": ev_s,
                "unverified_assumptions": int(unverified_assumptions),
                "assumption_penalty": round(assump_pen, 3),
                "required_privilege_level": required_privilege_level,
                "exploit_prerequisites_met": bool(exploit_prerequisites_met),
                "potential_impact": imp,
                "reachability": reach,
                "reproducibility": repro,
                "testing_risk": risk_pen,
                "verified_links": int(verified_links),
                "total_links": int(total_links),
            },
        }

    def link_dual_knowledge_record(
        self,
        record: dict[str, Any],
        *,
        hypothesis_id: str = "",
        endpoint: str = "",
        cross_source_links: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        """
        Project a normalized RedStack Vault or HackTricks record into the existing
        STRIX KnowledgeGraph with explicit provenance and non-auto-confirmation.
        Never creates a second graph database.
        """
        kid = str(record.get("knowledge_id") or "").strip()
        if not kid:
            return {"nodes_added": 0, "edges_added": 0}
        src_id = str(record.get("source_id") or "external").strip()
        ktype = str(record.get("knowledge_type") or "security_concept").strip().lower()
        entity_map = {
            "testing_procedure": "Procedure",
            "exploitation_technique": "Technique",
            "mitre_technique": "Technique",
            "sub_technique": "Technique",
            "attack_chain_reference": "AttackChain",
            "tool": "Tool",
            "command": "CommandRef",
            "vulnerability": "Vulnerability",
        }
        etype = entity_map.get(ktype, "KnowledgeRecord")
        nodes_added = 0
        edges_added = 0

        self.upsert_node(
            f"src:{src_id}",
            "ResearchSource",
            src_id,
            {
                "source_repository": record.get("source_repository", ""),
                "source_commit": record.get("source_commit", ""),
                "source_license": record.get("source_license", ""),
                "attribution": record.get("attribution", ""),
            },
        )
        nodes_added += 1

        self.upsert_node(
            kid,
            etype,
            str(record.get("normalized_title") or record.get("original_title") or kid)[:160],
            {
                "source_id": src_id,
                "source_file": record.get("source_file", ""),
                "source_url": record.get("source_url", ""),
                "source_license": record.get("source_license", ""),
                "security_domain": record.get("security_domain", ""),
                "vulnerability_class": record.get("vulnerability_class", ""),
                "content_hash": record.get("content_hash", ""),
                "advisory_only": True,
                "confirmed_vulnerability": False,
            },
        )
        nodes_added += 1

        self.add_typed_edge(
            f"src:{src_id}",
            "DOCUMENTED_BY",
            kid,
            epistemic_type="OBSERVED",
            confidence=0.95,
            provenance=f"{src_id}:{record.get('source_file', '')}",
            engagement_specific=False,
            extra={"provenance_class": "source_documented"},
        )
        edges_added += 1

        vcls = str(record.get("vulnerability_class") or "").strip()
        if vcls:
            vid = f"vuln_class:{vcls}"
            self.upsert_node(vid, "Vulnerability", vcls, {"domain": record.get("security_domain", "")})
            nodes_added += 1
            self.add_typed_edge(
                kid, "RELATED_TO", vid,
                epistemic_type="INFERRED", confidence=0.8,
                provenance=f"dual_kb:{src_id}", engagement_specific=False,
                extra={"provenance_class": "imported"},
            )
            edges_added += 1
            rc = str(record.get("root_cause") or "").strip()
            if rc:
                rcid = f"root_cause:{vcls}"
                self.upsert_node(rcid, "RootCause", rc[:160], {"vuln_class": vcls})
                nodes_added += 1
                self.add_typed_edge(
                    vid, "HAS_ROOT_CAUSE", rcid,
                    epistemic_type="INFERRED", confidence=0.85,
                    provenance=f"dual_kb:{src_id}", engagement_specific=False,
                    extra={"provenance_class": "source_documented"},
                )
                edges_added += 1

        for tech in (record.get("affected_technologies") or [])[:6]:
            t_str = str(tech).strip()
            if not t_str:
                continue
            tid = f"tech:{t_str.lower()}"
            self.upsert_node(tid, "Technology", t_str, {})
            nodes_added += 1
            self.add_typed_edge(
                tid, "RELATED_TO", kid,
                epistemic_type="INFERRED", confidence=0.75,
                provenance=f"dual_kb:{src_id}", engagement_specific=False,
                extra={"provenance_class": "imported"},
            )
            edges_added += 1

        for tool_name in (record.get("tool_references") or [])[:6]:
            tn = str(tool_name).strip()
            if not tn:
                continue
            tool_id = f"tool:{tn.lower()}"
            self.upsert_node(tool_id, "Tool", tn, {"reference_only": True})
            nodes_added += 1
            self.add_typed_edge(
                kid, "USES_TOOL", tool_id,
                epistemic_type="INFERRED", confidence=0.8,
                provenance=f"dual_kb:{src_id}", engagement_specific=False,
                extra={"provenance_class": "source_documented"},
            )
            edges_added += 1

        for plat in (record.get("affected_platforms") or [])[:4]:
            pl = str(plat).strip()
            if not pl:
                continue
            pid = f"platform:{pl.lower()}"
            self.upsert_node(pid, "Platform", pl, {})
            nodes_added += 1
            self.add_typed_edge(
                kid, "APPLIES_TO_PLATFORM", pid,
                epistemic_type="INFERRED", confidence=0.85,
                provenance=f"dual_kb:{src_id}", engagement_specific=False,
                extra={"provenance_class": "source_documented"},
            )
            edges_added += 1

        for attck in (record.get("related_ATTCK") or [])[:4]:
            aid = str(attck).strip()
            if not aid:
                continue
            tid = f"attck:{aid}"
            self.upsert_node(tid, "Technique", aid, {"framework": "MITRE_ATTACK"})
            nodes_added += 1
            self.add_typed_edge(
                kid, "MAPS_TO_ATTCK", tid,
                epistemic_type="INFERRED", confidence=0.85,
                provenance=f"dual_kb:{src_id}", engagement_specific=False,
                extra={"provenance_class": "source_documented"},
            )
            edges_added += 1

        if hypothesis_id:
            self.add_typed_edge(
                hypothesis_id, "SUPPORTED_BY_KNOWLEDGE", kid,
                epistemic_type="HYPOTHETICAL", confidence=0.7,
                provenance="strix_unified_brain", engagement_specific=True,
                extra={"provenance_class": "inferred_by_strix", "endpoint": endpoint},
            )
            edges_added += 1

        rel_map = {
            "same_as": "SAME_AS",
            "related_to": "RELATED_TO",
            "alternative_method": "ALTERNATIVE_METHOD",
            "extends": "EXTENDS",
            "conflicts_with": "CONFLICTS_WITH",
            "supersedes": "SUPERSEDES",
        }
        for lnk in (cross_source_links or [])[:12]:
            other_id = str(lnk.get("target_id") or lnk.get("other_knowledge_id") or "").strip()
            rel_key = rel_map.get(str(lnk.get("relation") or "related_to").lower(), "RELATED_TO")
            if other_id and other_id != kid:
                self.add_typed_edge(
                    kid, rel_key, other_id,
                    epistemic_type="INFERRED",
                    confidence=float(lnk.get("similarity", 0.7)),
                    provenance="dual_kb_correlation_engine",
                    engagement_specific=False,
                    extra={
                        "provenance_class": "inferred_by_strix",
                        "conflict_flagged": rel_key == "CONFLICTS_WITH",
                        "reason": str(lnk.get("reason") or "")[:160],
                    },
                )
                edges_added += 1

        return {"knowledge_id": kid, "nodes_added": nodes_added, "edges_added": edges_added}

    def get_neighbors(self, node_id: str, *, limit: int = 25) -> dict[str, Any]:
        """Return direct incoming and outgoing graph neighbors for a node."""
        nid = str(node_id or "").strip()
        with self._conn() as c:
            out_rows = c.execute(
                "SELECT edge_id, source_id, relation, target_id, properties_json FROM kg_edges WHERE source_id=? LIMIT ?",
                (nid, int(limit)),
            ).fetchall()
            in_rows = c.execute(
                "SELECT edge_id, source_id, relation, target_id, properties_json FROM kg_edges WHERE target_id=? LIMIT ?",
                (nid, int(limit)),
            ).fetchall()
        def _fmt(rows: list[Any]) -> list[dict[str, Any]]:
            res = []
            for r in rows:
                d = dict(r)
                try:
                    d["properties"] = json.loads(d.pop("properties_json") or "{}")
                except Exception:
                    d["properties"] = {}
                res.append(d)
            return res
        return {"node_id": nid, "outgoing": _fmt(out_rows), "incoming": _fmt(in_rows)}
