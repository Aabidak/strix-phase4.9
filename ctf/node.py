#!/usr/bin/env python3
"""
STRIX CTF Intelligence Node — Autonomous 12-Step Challenge Orchestrator
(`$STRIX_HOME/ctf/node.py`).

Operates completely independently from Enterprise VAPT (`enterprise_projects/`,
`AG-01`..`AG-16`, `methodology_run_state`, `egress_guard.py`, and `bin/strix`).
Respects global EMERGENCY_STOP without modifying VAPT state.
"""
from __future__ import annotations

import base64
import binascii
import codecs
import gzip
import hashlib
import http.cookiejar
import io
import json
import math
import os
import re
import struct
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
import zlib
from pathlib import Path
from typing import Any

from .analyzer import CTFChallengeAnalyzer, CTFStrategyPlanner
from .flag_engine import CTFFlagDetector, CTFResultValidator
from .memory_store import CTFKnowledgeEngine, CTFMemoryStore
from .models import (
    CTF_PROJECTS_ROOT,
    CTF_SPECIALISTS,
    CTFChallengeSpec,
    STRIX_DIR,
    new_ctf_id,
    utc_now,
)
from .tool_selector import CTFToolSelector


def _global_emergency_stop_active() -> bool:
    """Respect VAPT/global emergency stop files cleanly (read-only check)."""
    for p in (STRIX_DIR / "EMERGENCY_STOP", CTF_PROJECTS_ROOT / "EMERGENCY_STOP"):
        if p.exists():
            return True
    return False


class CTFIntelligenceNode:
    """
    Independent CTF Intelligence Subsystem inside the Strix Brain.
    Implements the 12-step autonomous challenge lifecycle with isolated storage,
    real verified Kali tool execution, strategy revision, decoy flag rejection,
    and sanitized cross-challenge learning.
    """

    def __init__(
        self,
        *,
        base_root: Path | None = None,
        tool_selector: CTFToolSelector | None = None,
        knowledge_engine: CTFKnowledgeEngine | None = None,
        reasoner: Any | None = None,
    ) -> None:
        self.base_root = base_root or CTF_PROJECTS_ROOT
        self.tools = tool_selector or CTFToolSelector()
        self.knowledge = knowledge_engine or CTFKnowledgeEngine(base_root=self.base_root)
        self.analyzer = CTFChallengeAnalyzer()
        self.planner = CTFStrategyPlanner()
        self.flag_detector = CTFFlagDetector()
        self.flag_validator = CTFResultValidator()
        self.reasoner = reasoner

    def solve_challenge(self, spec: CTFChallengeSpec) -> dict[str, Any]:
        """Run the full 12-step autonomous CTF challenge lifecycle."""
        t0 = time.monotonic()
        store = CTFMemoryStore(spec.project_id, base_root=self.base_root)
        started_at = utc_now()

        # Runtime budget counters + isolated per-challenge HTTP cookie jar
        counters = {"tool_calls": 0, "http_requests": 0, "rounds": 0}
        cookie_jar = http.cookiejar.CookieJar()
        self._active_http_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cookie_jar))
        self._active_cookie_jar = cookie_jar
        discovered_blobs: list[tuple[str, str, str]] = []  # (source, method, text)
        failed_strategies: set[str] = set()
        succeeded_strategies: list[str] = []
        tools_used_set: set[str] = set()
        executed_specialists: set[str] = set()
        all_candidates: list[dict[str, Any]] = []
        seen_candidate_vals: set[str] = set()

        def _budget_exceeded() -> str:
            if _global_emergency_stop_active():
                return "emergency_stop_active"
            if (time.monotonic() - t0) >= float(spec.budget.max_time_sec):
                return f"time_budget_exceeded:{spec.budget.max_time_sec}s"
            if counters["tool_calls"] >= int(spec.budget.max_tool_calls):
                return f"tool_call_budget_exceeded:{spec.budget.max_tool_calls}"
            if counters["http_requests"] >= int(spec.budget.max_http_requests):
                return f"http_request_budget_exceeded:{spec.budget.max_http_requests}"
            return ""

        def _record_challenge(stage: str, status: str, **extra: Any) -> None:
            rec = {
                "challenge_id": spec.challenge_id,
                "project_id": spec.project_id,
                "title": spec.title,
                "description": spec.description,
                "target_url": spec.target_url,
                "artifact_paths": spec.artifact_paths,
                "scope": spec.scope.to_dict(),
                "budget": spec.budget.to_dict(),
                "started_at": started_at,
                "stage": stage,
                "status": status,
                "elapsed_sec": round(time.monotonic() - t0, 3),
                **extra,
            }
            store.upsert_challenge(rec)

        # STEP 1: Receive challenge & check authorization/scope
        _record_challenge("RECEIVED", "active")
        store.kg_upsert_node(spec.challenge_id, f"chal:{spec.challenge_id}", "Challenge", spec.title, {"description": spec.description[:300]})

        if not spec.scope.authorized:
            _record_challenge("BLOCKED_AUTH", "blocked", completed_at=utc_now(), summary="Challenge authorization flag is False; execution halted safely.")
            return self._finalize_report(spec, store, classification={}, inspection={}, status="blocked_auth", elapsed=round(time.monotonic() - t0, 3), budget_reason="challenge_not_authorized", prior_lessons=[])

        if _global_emergency_stop_active():
            _record_challenge("BLOCKED_AUTH", "stopped", completed_at=utc_now(), summary="Global EMERGENCY_STOP active; CTF node stopped safely.")
            return self._finalize_report(spec, store, classification={}, inspection={}, status="stopped_emergency", elapsed=round(time.monotonic() - t0, 3), budget_reason="emergency_stop_active", prior_lessons=[])

        if spec.target_url:
            ok_u, why_u = spec.scope.is_url_authorized(spec.target_url)
            if not ok_u:
                _record_challenge("BLOCKED_AUTH", "blocked", completed_at=utc_now(), summary=f"Target URL blocked by CTFScopePolicy ({why_u}).")
                return self._finalize_report(spec, store, classification={}, inspection={}, status="blocked_scope", elapsed=round(time.monotonic() - t0, 3), budget_reason=why_u, prior_lessons=[])

        # STEP 2 & 3: Inspect provided materials & classify category (multi-signal, NOT title-only)
        inspection = self.analyzer.inspect_artifacts(spec, store, self.tools)
        if inspection.get("artifacts"):
            counters["tool_calls"] += len(inspection["artifacts"])  # `file` calls made during inspection
            tools_used_set.add("file")
        classification = self.analyzer.classify_challenge(spec, inspection)
        cat = classification["category"]
        store.kg_upsert_node(spec.challenge_id, f"cat:{cat}", "Category", cat, {"confidence": classification["confidence"]})
        store.kg_add_edge(spec.challenge_id, f"chal:{spec.challenge_id}", "HAS_CATEGORY", f"cat:{cat}")

        _record_challenge(
            "MATERIALS_INSPECTED",
            "active",
            category=cat,
            category_confidence=classification["confidence"],
            category_signals=classification["reasons"],
        )

        # Handle completely missing / invalid / zero-byte artifacts with no target URL gracefully
        if not inspection.get("has_valid_inputs"):
            reason = f"No valid challenge artifacts or authorized URL provided (invalid={inspection.get('missing_or_invalid')})."
            _record_challenge(
                "FAILED",
                "invalid_artifact",
                category=cat,
                category_confidence=classification["confidence"],
                category_signals=classification["reasons"],
                completed_at=utc_now(),
                summary=reason,
            )
            return self._finalize_report(spec, store, classification=classification, inspection=inspection, status="invalid_artifact", elapsed=round(time.monotonic() - t0, 3), budget_reason="", prior_lessons=[], note=reason)

        # Seed initial clues from description, text artifacts, & Phase 4.8.1 deep artifact comprehension
        if spec.description:
            discovered_blobs.append(("challenge_description", "description_inspection", spec.description))
        for art in inspection["artifacts"]:
            if art.get("is_text") and art.get("text_preview"):
                try:
                    with Path(art["path"]).open("rb") as _tfh:
                        full_t = _tfh.read(65536).decode("utf-8", errors="ignore")
                    discovered_blobs.append((art["name"], "text_artifact_read", full_t))
                except OSError:
                    pass
            if getattr(spec, "deep_artifact_analysis", True) and art.get("path"):
                try:
                    from .artifact_comprehension import analyze_artifact_deep
                    deep_res = analyze_artifact_deep(
                        art["path"],
                        description=spec.description,
                        flag_formats=spec.flag_formats,
                        expected_flag_sha256=spec.expected_flag_sha256,
                    )
                    if deep_res.get("ok"):
                        art["deep_comprehension"] = {
                            "format_kind": deep_res.get("format_kind"),
                            "artifact_sha256": deep_res.get("artifact_sha256"),
                            "bytes_analyzed": deep_res.get("bytes_analyzed"),
                            "truncated": deep_res.get("truncated"),
                            "decoded_streams_count": deep_res.get("decoded_streams_count"),
                            "structured_fields": deep_res.get("structured_fields"),
                        }
                        for dc in (deep_res.get("candidates") or []):
                            cval = str(dc.get("value") or "")
                            dmeth = str(dc.get("discovery_method") or "deep_artifact_comprehension")
                            if cval:
                                discovered_blobs.append((f"{art['name']}:{dmeth}", f"deep_comprehension:{dmeth}", cval))
                except Exception:
                    pass

        # STEP 4 & 5: Build strategy plan informed by CTFKnowledgeEngine
        plan = self.planner.build_initial_plan(spec, classification, inspection, self.knowledge)
        prior_lessons = plan["prior_lessons_retrieved"]
        hyp_queue: list[dict[str, Any]] = []
        for h in plan["hypotheses"]:
            saved_h = store.upsert_hypothesis(h)
            hyp_queue.append(saved_h)
            store.kg_upsert_node(spec.challenge_id, f"hyp:{saved_h['hypothesis_id']}", "Hypothesis", saved_h["title"], {"strategy": saved_h["strategy"], "priority": saved_h["priority"]})
            store.kg_add_edge(spec.challenge_id, f"chal:{spec.challenge_id}", "EXPLORES", f"hyp:{saved_h['hypothesis_id']}")

        # STEP 6: Select verified installed tools for category
        avail_tools = self.tools.select_tools_for_category(cat)
        _record_challenge("TOOLS_SELECTED", "active", category=cat, category_confidence=classification["confidence"], category_signals=classification["reasons"])

        # STEP 7, 8, 9: Bounded iterative hypothesis execution + strategy revision
        budget_stop_reason = ""
        valid_flag_found = False

        def _scan_new_candidates(blobs: list[tuple[str, str, str]]) -> list[dict[str, Any]]:
            newly_found: list[dict[str, Any]] = []
            for src_loc, disc_meth, txt in blobs:
                cands = self.flag_detector.extract_candidates(
                    challenge_id=spec.challenge_id,
                    text=txt,
                    flag_formats=spec.flag_formats,
                    source_location=src_loc,
                    discovery_method=disc_meth,
                )
                for c in cands:
                    if c["value"] in seen_candidate_vals:
                        continue
                    seen_candidate_vals.add(c["value"])
                    saved_c = store.upsert_flag_candidate(c)
                    all_candidates.append(saved_c)
                    newly_found.append(saved_c)
                    store.kg_upsert_node(spec.challenge_id, f"flag:{saved_c['candidate_id']}", "FlagCandidate", saved_c["value"][:80], {"status": saved_c["validation_status"], "method": saved_c["discovery_method"]})
                    store.kg_add_edge(spec.challenge_id, f"chal:{spec.challenge_id}", "PRODUCED_CANDIDATE", f"flag:{saved_c['candidate_id']}")
            return newly_found

        # Also scan raw text clues (catching any direct or decoy flags for validator review)
        _scan_new_candidates(discovered_blobs)

        round_num = 1
        while round_num <= int(spec.budget.max_rounds):
            counters["rounds"] = round_num
            budget_stop_reason = _budget_exceeded()
            if budget_stop_reason:
                break

            round_hyps = [h for h in hyp_queue if h.get("status") == "pending" and int(h.get("round_num") or 1) <= round_num]
            if not round_hyps:
                if not valid_flag_found and round_num < int(spec.budget.max_rounds):
                    revised = self.planner.revise_after_failure(spec, failed_strategies, [b[0] for b in discovered_blobs], round_num + 1)
                    if not revised:
                        break
                    for rh in revised:
                        sh = store.upsert_hypothesis(rh)
                        hyp_queue.append(sh)
                round_num += 1
                continue

            _record_challenge("EXECUTING_ANALYSIS" if round_num == 1 else "FOLLOWUP_INVESTIGATION", "active", category=cat, category_confidence=classification["confidence"], category_signals=classification["reasons"])

            for hyp in round_hyps:
                budget_stop_reason = _budget_exceeded()
                if budget_stop_reason:
                    break
                strat = hyp["strategy"]
                if strat in failed_strategies:
                    continue

                sid = hyp.get("specialist_id") or "CTF-10"
                sname = (CTF_SPECIALISTS.get(sid) or {}).get("name", sid)
                task = store.upsert_task({
                    "challenge_id": spec.challenge_id,
                    "specialist_id": sid,
                    "specialist_name": sname,
                    "objective": hyp["title"],
                    "hypothesis_id": hyp["hypothesis_id"],
                    "status": "running",
                    "genuinely_executed": False,
                })

                new_blobs, used_tools, ev_ids, strat_note = self._execute_strategy(
                    strategy=strat,
                    spec=spec,
                    inspection=inspection,
                    prior_blobs=discovered_blobs,
                    store=store,
                    task_id=task["task_id"],
                    specialist_id=sid,
                    counters=counters,
                )
                for ut in used_tools:
                    tools_used_set.add(ut)
                if used_tools or new_blobs or ev_ids:
                    executed_specialists.add(sid)

                discovered_blobs.extend(new_blobs)
                new_cands = _scan_new_candidates(new_blobs)

                # Validate newly discovered candidates immediately via CTF-11 so we stop early once a VALID flag is confirmed
                got_promising = False
                if new_cands:
                    for nc in new_cands:
                        v = self.flag_validator.validate_candidate(nc, spec, http_opener=self._active_http_opener)
                        store.upsert_flag_candidate(v)
                        for idx, ac in enumerate(all_candidates):
                            if ac["candidate_id"] == v["candidate_id"]:
                                all_candidates[idx] = v
                        if v["validation_status"] == "VALID":
                            valid_flag_found = True
                            got_promising = True
                        elif v["validation_status"] == "CANDIDATE" and v.get("confidence", 0) >= 0.75:
                            got_promising = True

                if got_promising:
                    hyp["status"] = "succeeded"
                    succeeded_strategies.append(strat)
                    store.kg_add_edge(spec.challenge_id, f"chal:{spec.challenge_id}", "SOLVED_WITH", f"hyp:{hyp['hypothesis_id']}")
                else:
                    hyp["status"] = "failed"
                    hyp["failure_reason"] = strat_note or "No valid candidate flag yielded by this strategy."
                    failed_strategies.add(strat)
                    store.kg_add_edge(spec.challenge_id, f"chal:{spec.challenge_id}", "FAILED_WITH", f"hyp:{hyp['hypothesis_id']}")
                store.upsert_hypothesis(hyp)

                store.upsert_task({
                    **task,
                    "status": "completed",
                    "genuinely_executed": bool(used_tools or ev_ids or new_blobs),
                    "tools_executed": sorted(set(used_tools)),
                    "evidence_refs": ev_ids[:8],
                    "outcome": f"{hyp['status'].upper()}: {strat_note[:240]} (new_candidates={len(new_cands)})",
                    "completed_at": utc_now(),
                })

                if valid_flag_found:
                    break

            if valid_flag_found or budget_stop_reason:
                break
            round_num += 1

        # Optional bounded LLM artifact transform pass (never self-approves candidates)
        llm_enabled = bool(getattr(spec, "ai_assist", False) or os.environ.get("STRIX_CTF_LLM_SOLVER") == "1")
        if not valid_flag_found and not budget_stop_reason and llm_enabled and discovered_blobs:
            try:
                from intelligence.llm_reasoner import LLMSpecialistReasoner, execute_safe_transform_pipeline

                active_reasoner = self.reasoner or LLMSpecialistReasoner()
                max_ai_turns = max(1, min(2, int(getattr(spec, "ai_max_turns", 2) or 2)))
                ai_profile = str(getattr(spec, "ai_profile", "BALANCED") or "BALANCED")
                prior_attempts: list[str] = []
                llm_telemetry: dict[str, Any] = {
                    "enabled": True,
                    "turns": 0,
                    "tokens_used": 0,
                    "providers_used": [],
                    "models_used": [],
                    "steps_applied": [],
                    "rejected_steps": [],
                    "solved_by_llm": False,
                    "offline_fallback": False,
                    "latency_ms": 0.0,
                }
                # Prioritize original raw artifact file reads over later speculative XOR/decode outputs
                raw_file_blobs = [
                    b for b in discovered_blobs
                    if b[2] and b[1] in ("text_artifact_read", "artifact_file_read")
                ]
                seen_blob_keys: set[tuple[str, str]] = set()
                sample_blobs: list[tuple[str, str, str]] = []
                for b in raw_file_blobs:
                    bk = (b[0], b[2][:200])
                    if bk not in seen_blob_keys:
                        seen_blob_keys.add(bk)
                        sample_blobs.append(b)
                if not sample_blobs and spec.artifact_paths:
                    for ap in spec.artifact_paths[:4]:
                        try:
                            p_obj = Path(ap)
                            if p_obj.is_file():
                                txt = p_obj.read_bytes()[:65536].decode("utf-8", errors="ignore")
                                if txt.strip():
                                    sample_blobs.append((p_obj.name, "text_artifact_read", txt))
                        except OSError:
                            continue
                for b in reversed(discovered_blobs):
                    if len(sample_blobs) >= 4:
                        break
                    if b[2] and b[1] not in ("web_root_response", "description_inspection"):
                        bk = (b[0], b[2][:200])
                        if bk not in seen_blob_keys:
                            seen_blob_keys.add(bk)
                            sample_blobs.append(b)
                if not sample_blobs:
                    sample_blobs = discovered_blobs[-2:]
                for turn_i in range(max_ai_turns):
                    if valid_flag_found:
                        break
                    target_src, _target_meth, target_txt = sample_blobs[turn_i % len(sample_blobs)]
                    prop = active_reasoner.propose_artifact_transform_pipeline(
                        challenge_title=spec.title,
                        challenge_description=spec.description,
                        artifact_excerpt=target_txt[:2400],
                        category=cat,
                        difficulty=str(classification.get("estimated_difficulty") or "Intermediate"),
                        prior_attempts=prior_attempts,
                        max_steps=6,
                        profile=ai_profile,
                    )
                    llm_telemetry["turns"] += 1
                    llm_telemetry["tokens_used"] += int(prop.get("tokens_used") or 0)
                    llm_telemetry["latency_ms"] = round(llm_telemetry["latency_ms"] + float(prop.get("latency_ms") or 0.0), 2)
                    llm_telemetry["rejected_steps"].extend(prop.get("rejected_steps") or [])
                    if prop.get("provider") and prop["provider"] not in llm_telemetry["providers_used"]:
                        llm_telemetry["providers_used"].append(prop["provider"])
                    if prop.get("model") and prop["model"] not in llm_telemetry["models_used"]:
                        llm_telemetry["models_used"].append(prop["model"])
                    if prop.get("offline_fallback") or not prop.get("steps"):
                        llm_telemetry["offline_fallback"] = bool(prop.get("offline_fallback"))
                        break

                    pipe_res = execute_safe_transform_pipeline(target_txt, prop["steps"])
                    llm_telemetry["steps_applied"].extend(pipe_res.get("steps_applied") or [])
                    llm_telemetry["rejected_steps"].extend(pipe_res.get("rejected_steps") or [])
                    prior_attempts.append(
                        f"turn={turn_i + 1} steps={pipe_res.get('steps_applied')} ok={pipe_res.get('ok')} err={pipe_res.get('error')}"
                    )
                    if pipe_res.get("ok") and pipe_res.get("output_text"):
                        out_txt = str(pipe_res["output_text"])
                        decoded_blob = [(f"{target_src}:llm_pipe_t{turn_i + 1}", "llm_artifact_reasoning", out_txt)]
                        discovered_blobs.extend(decoded_blob)
                        new_cands = _scan_new_candidates(decoded_blob)
                        got_real = False
                        for nc in new_cands:
                            vc = self.flag_validator.validate_candidate(nc, spec, http_opener=self._active_http_opener)
                            store.upsert_flag_candidate(vc)
                            for idx, ac in enumerate(all_candidates):
                                if ac["candidate_id"] == vc["candidate_id"]:
                                    all_candidates[idx] = vc
                            if vc["validation_status"] == "VALID":
                                valid_flag_found = True
                                llm_telemetry["solved_by_llm"] = True
                                got_real = True
                            elif vc["validation_status"] == "CANDIDATE":
                                got_real = True
                        if got_real:
                            tools_used_set.add("llm_artifact_reasoner")
                            if "llm_artifact_reasoning" not in succeeded_strategies:
                                succeeded_strategies.append("llm_artifact_reasoning")
                        # Feed transformed output into next turn if another step is needed
                        sample_blobs.append((f"{target_src}:t{turn_i + 1}", "llm_artifact_reasoning", out_txt))
                store.store_evidence(
                    spec.challenge_id,
                    kind="llm_reasoning_telemetry",
                    source="LLMSpecialistReasoner:artifact",
                    content=json.dumps(llm_telemetry, indent=2),
                )
            except Exception as _llm_exc:
                store.store_evidence(
                    spec.challenge_id,
                    kind="llm_reasoning_telemetry",
                    source="LLMSpecialistReasoner:artifact",
                    content=json.dumps({"enabled": True, "error": str(_llm_exc)[:240]}),
                )

        # STEP 10 & 11: Dedicated Flag-Verification-Specialist (CTF-11) final pass over ALL candidates
        _record_challenge("VALIDATING_FLAGS", "active", category=cat, category_confidence=classification["confidence"], category_signals=classification["reasons"])
        if all_candidates:
            v_task = store.upsert_task({
                "challenge_id": spec.challenge_id,
                "specialist_id": "CTF-11",
                "specialist_name": CTF_SPECIALISTS["CTF-11"]["name"],
                "objective": f"Validate {len(all_candidates)} candidate flag(s) and eliminate decoys/misleading strings.",
                "status": "running",
                "genuinely_executed": False,
            })
            validated_list: list[dict[str, Any]] = []
            for cand in all_candidates:
                vc = self.flag_validator.validate_candidate(cand, spec, http_opener=self._active_http_opener)
                store.upsert_flag_candidate(vc)
                validated_list.append(vc)
            all_candidates = validated_list
            executed_specialists.add("CTF-11")
            ev_val = store.store_evidence(
                spec.challenge_id,
                kind="flag_validation_summary",
                source="CTF-11:Flag-Verification-Specialist",
                content=json.dumps([{"value": c["value"], "status": c["validation_status"], "reason": c["validation_reason"]} for c in all_candidates], indent=2),
            )
            store.upsert_task({
                **v_task,
                "status": "completed",
                "genuinely_executed": True,
                "tools_executed": ["CTFResultValidator"],
                "evidence_refs": [ev_val["evidence_id"]],
                "outcome": f"Validated {len(all_candidates)} candidates: valid={sum(1 for c in all_candidates if c['validation_status']=='VALID')}, candidate={sum(1 for c in all_candidates if c['validation_status']=='CANDIDATE')}, invalid={sum(1 for c in all_candidates if c['validation_status']=='INVALID')}",
                "completed_at": utc_now(),
            })

        # STEP 12: Persist strictly sanitized reusable lesson into CTFKnowledgeEngine & produce final report
        valid_flags = [c for c in all_candidates if c["validation_status"] == "VALID"]
        evidence_cands = [c for c in all_candidates if c["validation_status"] == "CANDIDATE"]
        invalid_flags = [c for c in all_candidates if c["validation_status"] == "INVALID"]

        if budget_stop_reason:
            final_stage = "BUDGET_EXHAUSTED"
            final_status = "budget_exhausted"
        elif valid_flags:
            final_stage = "COMPLETED"
            final_status = "solved_validated"
        elif evidence_cands:
            final_stage = "COMPLETED"
            final_status = "candidate_found_unvalidated"
        else:
            final_stage = "COMPLETED"
            final_status = "no_valid_flag_found"

        # Record sanitized lesson ONLY (strictly stripping all flag values & paths!)
        private_strip = [c["value"] for c in all_candidates] + list(spec.artifact_paths)
        if succeeded_strategies or failed_strategies:
            lesson_txt = (
                f"Category {cat}: succeeded with {', '.join(succeeded_strategies) or 'none'}; "
                f"unsuccessful approaches: {', '.join(sorted(failed_strategies)) or 'none'}."
            )
            self.knowledge.record_lesson(
                category=cat,
                indicators=inspection.get("indicators") or [cat],
                successful_techniques=succeeded_strategies,
                tools_used=sorted(tools_used_set),
                failed_approaches=sorted(failed_strategies),
                reusable_lesson=lesson_txt,
                private_values_to_strip=private_strip,
            )

        elapsed = round(time.monotonic() - t0, 3)
        multi_stage_trace = {
            "estimated_difficulty": classification.get("estimated_difficulty", "Intermediate"),
            "stages_expected": int(classification.get("stages_expected") or 1),
            "completed_prerequisites": list(succeeded_strategies),
            "intermediate_findings_count": len(discovered_blobs),
            "unresolved_questions": (
                [] if valid_flags else [
                    f"No authoritative oracle matched among {len(evidence_cands)} candidate(s)." if evidence_cands
                    else f"Strategies completed without finding matching {spec.category_hint or cat} flag payload."
                ]
            ),
            "missing_evidence": list(classification.get("stage_prerequisites") or []) if not valid_flags else [],
            "alternative_explanations": list(classification.get("alternative_explanations") or []) if not valid_flags else [],
            "rounds_executed": int(counters.get("rounds") or 1),
        }
        summary = (
            f"category={cat} ({classification['confidence']}) | status={final_status} | "
            f"valid={len(valid_flags)} candidate={len(evidence_cands)} invalid_rejected={len(invalid_flags)} | "
            f"specialists={len(executed_specialists)} tools={len(tools_used_set)} elapsed={elapsed}s"
        )
        report = self._finalize_report(
            spec,
            store,
            classification=classification,
            inspection=inspection,
            status=final_status,
            elapsed=elapsed,
            budget_reason=budget_stop_reason,
            prior_lessons=prior_lessons,
            avail_tools=[t["name"] for t in avail_tools],
            counters=counters,
            note=summary,
        )
        report["multi_stage_trace"] = multi_stage_trace
        _record_challenge(
            final_stage,
            final_status,
            category=cat,
            category_confidence=classification["confidence"],
            category_signals=classification["reasons"],
            completed_at=utc_now(),
            summary=summary,
            report=report,
        )
        return report

    # ==========================================================================
    # SPECIALIST STRATEGY IMPLEMENTATIONS (REAL KALI TOOLS + SAFE PYTHON ANALYZERS)
    # ==========================================================================

    def _execute_strategy(
        self,
        *,
        strategy: str,
        spec: CTFChallengeSpec,
        inspection: dict[str, Any],
        prior_blobs: list[tuple[str, str, str]],
        store: CTFMemoryStore,
        task_id: str,
        specialist_id: str,
        counters: dict[str, int],
    ) -> tuple[list[tuple[str, str, str]], list[str], list[str], str]:
        blobs: list[tuple[str, str, str]] = []
        used_tools: list[str] = []
        ev_ids: list[str] = []

        if strategy == "web_interactive_ctf_investigator":
            from .web_ctf_investigator import investigate_web_ctf
            max_http = int(spec.budget.max_http_requests)
            inv_cap = max(12, max_http - 12) if max_http >= 24 else max_http
            return investigate_web_ctf(
                spec=spec,
                store=store,
                http_opener=self._active_http_opener,
                cookie_jar=getattr(self, "_active_cookie_jar", None),
                counters=counters,
                prior_blobs=prior_blobs,
                flag_detector=self.flag_detector,
                flag_validator=self.flag_validator,
                timeout=4.0,
                investigator_http_cap=inv_cap,
                reasoner=self.reasoner,
            )
        if strategy == "web_http_header_cookie_audit":
            return self._strat_web_headers_cookies(spec, store, task_id, specialist_id, counters)
        if strategy == "web_ctf_deep_surface_audit":
            return self._strat_web_ctf_deep_surface_audit(spec, inspection, prior_blobs, store, counters)
        if strategy == "web_jwt_source_api_audit":
            return self._strat_web_jwt_source_api(spec, inspection, prior_blobs, store, task_id, specialist_id, counters)
        if strategy == "web_robots_js_endpoint_audit":
            return self._strat_web_robots_js(spec, store, task_id, specialist_id, counters)
        if strategy == "multifile_cross_correlate":
            return self._strat_multifile_cross_correlate(spec, inspection, store)
        if strategy == "crypto_classical_modern_suite":
            return self._strat_crypto_pro_suite(spec, inspection, prior_blobs, store)
        if strategy == "crypto_multi_layer_decode":
            return self._strat_crypto_multi_decode(spec, prior_blobs, store)
        if strategy == "crypto_caesar_rot_sweep":
            return self._strat_crypto_caesar_sweep(spec, prior_blobs, store)
        if strategy == "crypto_xor_and_rsa_analysis":
            return self._strat_crypto_xor_rsa(spec, inspection, prior_blobs, store)
        if strategy == "forensics_deep_artifact_audit":
            return self._strat_forensics_pro_deep(spec, inspection, store)
        if strategy == "forensics_strings_meta_eof":
            return self._strat_forensics_strings_eof(spec, inspection, store, task_id, specialist_id, counters)
        if strategy == "forensics_carve_and_decompress":
            return self._strat_forensics_carve(spec, inspection, store, task_id, specialist_id, counters)
        if strategy == "stego_advanced_extract":
            return self._strat_stego_pro_advanced(spec, inspection, store)
        if strategy == "stego_metadata_chunks_eof":
            return self._strat_stego_meta_chunks(spec, inspection, store, task_id, specialist_id, counters)
        if strategy == "stego_lsb_extract":
            return self._strat_stego_lsb(spec, inspection, store)
        if strategy == "re_script_bytecode_audit":
            return self._strat_re_pro_scripts(spec, inspection, store)
        if strategy == "re_static_binary_inspect":
            return self._strat_re_static_inspect(spec, inspection, store, task_id, specialist_id, counters)
        if strategy == "re_static_deobfuscate":
            return self._strat_re_deobfuscate(spec, inspection, prior_blobs, store)
        if strategy == "pwn_binary_triage_helper":
            return self._strat_pwn_pro_triage(spec, inspection, store)
        if strategy == "net_tshark_extract":
            return self._strat_net_tshark(spec, inspection, store, task_id, specialist_id, counters)
        if strategy == "osint_metadata_intel":
            return self._strat_osint_pro_metadata(spec, inspection, store)
        return blobs, used_tools, ev_ids, f"Unknown strategy '{strategy}'"

    # -- Web Strategies (STRICTLY within CTFScopePolicy.allowed_origins) --
    def _safe_ctf_http_get_candidates(
        self,
        rel_or_url: str,
        spec: CTFChallengeSpec,
        store: CTFMemoryStore,
        counters: dict[str, int],
        *,
        origin: str | None = None,
        base_prefix: str | None = None,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        from .web_ctf_investigator import _compute_origin_and_prefix, _resolve_candidate_urls
        if not spec.target_url:
            return self._safe_ctf_http_get(rel_or_url, spec, store, counters, extra_headers=extra_headers)
        if origin is None or base_prefix is None:
            origin, base_prefix = _compute_origin_and_prefix(spec.target_url)
        candidates = _resolve_candidate_urls(rel_or_url, spec.target_url, origin, base_prefix)
        if not candidates:
            return {"ok": False, "blocked": True, "reason": "forbidden_or_invalid_candidate", "status": 0, "final_url": "", "headers": {}, "cookies": [], "session_cookie_names": [], "body": ""}
        last: dict[str, Any] = {"ok": False, "status": 0, "final_url": candidates[0], "headers": {}, "cookies": [], "session_cookie_names": [], "body": ""}
        for cand_url in candidates:
            ok_sc, why_sc = spec.scope.is_url_authorized(cand_url)
            if not ok_sc:
                last = {"ok": False, "blocked": True, "reason": why_sc, "status": 0, "final_url": cand_url, "headers": {}, "cookies": [], "session_cookie_names": [], "body": ""}
                continue
            r = self._safe_ctf_http_get(cand_url, spec, store, counters, extra_headers=extra_headers)
            last = r
            if r.get("reason") == "http_budget_exceeded":
                return r
            if r.get("status") != 404:
                return r
        return last

    def _safe_ctf_http_get(
        self,
        url: str,
        spec: CTFChallengeSpec,
        store: CTFMemoryStore,
        counters: dict[str, int],
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        from .web_ctf_investigator import _FORBIDDEN_SUBPATHS
        if not str(url or "").startswith(("http://", "https://")) and spec.target_url:
            return self._safe_ctf_http_get_candidates(url, spec, store, counters, extra_headers=extra_headers)
        if any(f in str(url or "") for f in _FORBIDDEN_SUBPATHS):
            return {"ok": False, "blocked": True, "reason": "forbidden_instance_control", "status": 0, "final_url": url, "headers": {}, "body": ""}
        ok_sc, why_sc = spec.scope.is_url_authorized(url)
        if not ok_sc:
            return {"ok": False, "blocked": True, "reason": why_sc, "status": 0, "final_url": url, "headers": {}, "body": ""}
        if counters["http_requests"] >= int(spec.budget.max_http_requests):
            return {"ok": False, "blocked": True, "reason": "http_budget_exceeded", "status": 0, "final_url": url, "headers": {}, "body": ""}
        counters["http_requests"] += 1
        hdrs_out = {"User-Agent": "STRIX-CTF-Node/1.0", "Connection": "close", **(extra_headers or {})}
        sess_ck = str(getattr(spec.scope, "session_cookie", "") or "").strip()
        if sess_ck and "Cookie" not in hdrs_out:
            hdrs_out["Cookie"] = sess_ck
        req = urllib.request.Request(url, headers=hdrs_out)
        opener = getattr(self, "_active_http_opener", None)
        open_fn = opener.open if opener is not None else urllib.request.urlopen
        try:
            with open_fn(req, timeout=8) as r:
                body = r.read(65536).decode("utf-8", errors="ignore")
                hdrs = {k.lower(): v for k, v in r.headers.items()}
                cookies = r.headers.get_all("Set-Cookie") or []
                cjar = getattr(self, "_active_cookie_jar", None)
                ck_names = sorted({c.name for c in cjar}) if cjar is not None else []
                return {"ok": True, "status": r.status, "final_url": r.geturl(), "headers": hdrs, "cookies": cookies, "session_cookie_names": ck_names, "body": body}
        except urllib.error.HTTPError as he:
            body = he.read(32768).decode("utf-8", errors="ignore") if he.fp else ""
            return {"ok": True, "status": he.code, "final_url": url, "headers": {k.lower(): v for k, v in (he.headers.items() if he.headers else [])}, "cookies": [], "session_cookie_names": [], "body": body}
        except Exception as exc:
            return {"ok": False, "status": 0, "error": str(exc)[:180], "headers": {}, "cookies": [], "session_cookie_names": [], "body": ""}

    def _strat_web_headers_cookies(self, spec: CTFChallengeSpec, store: CTFMemoryStore, task_id: str, sid: str, counters: dict[str, int]):
        if not spec.target_url:
            return [], [], [], "No target_url supplied."
        res = self._safe_ctf_http_get(spec.target_url, spec, store, counters)
        if not res.get("ok"):
            return [], [], [], f"HTTP GET failed or blocked: {res.get('reason') or res.get('error')}"
        ev = store.store_evidence(spec.challenge_id, "web_root_response", spec.target_url, json.dumps({"status": res["status"], "headers": res["headers"], "cookies": res.get("cookies"), "body_preview": res["body"][:2000]}, indent=2))
        blobs: list[tuple[str, str, str]] = []
        hdr_blob = "\n".join(f"{k}: {v}" for k, v in res["headers"].items())
        blobs.append((f"{spec.target_url} [headers]", "http_header_inspection", hdr_blob))
        blobs.append((f"{spec.target_url} [body]", "http_body_inspection", res["body"]))
        # Decode Base64 / URL-encoded values inside custom headers and cookies
        for k, v in list(res["headers"].items()) + [("set-cookie", c) for c in (res.get("cookies") or [])]:
            raw_v = urllib.parse.unquote(str(v))
            for tok in re.findall(r"[A-Za-z0-9+/=_-]{12,240}", raw_v):
                sub = tok.split("=", 1)[1] if ("=" in tok and not re.fullmatch(r"[A-Za-z0-9+/]+={1,2}", tok)) else tok
                for cand_t in (tok, sub):
                    dec = self._try_b64_or_hex(cand_t)
                    if dec:
                        blobs.append((f"{spec.target_url} [header/cookie:{k}]", "http_cookie_header_decode", dec))
        return blobs, ["python3:urllib"], [ev["evidence_id"]], f"Fetched {spec.target_url} (HTTP {res['status']}, {len(res['headers'])} headers)."

    def _strat_web_robots_js(self, spec: CTFChallengeSpec, store: CTFMemoryStore, task_id: str, sid: str, counters: dict[str, int]):
        if not spec.target_url:
            return [], [], [], "No target_url supplied."
        from .web_ctf_investigator import _compute_origin_and_prefix
        origin, base_prefix = _compute_origin_and_prefix(spec.target_url)
        blobs: list[tuple[str, str, str]] = []
        ev_ids: list[str] = []
        paths_to_check: list[str] = ["/robots.txt"]
        # Discover links/scripts from root first (prefix-aware & skipping _instance/ portal controls)
        r0 = self._safe_ctf_http_get(spec.target_url, spec, store, counters)
        if r0.get("ok"):
            for m in re.findall(r"""(?:href|src|action)\s*=\s*['"](/[^'"#?]{1,96})['"]""", r0["body"], re.I):
                if "/_instance/" in m or m.startswith(("/target-static/", "/labs/")):
                    continue
                if m not in paths_to_check:
                    paths_to_check.append(m)
            for cm in re.findall(r"<!--([\s\S]*?)-->", r0["body"]):
                for pm in re.findall(r"(/[a-zA-Z0-9_./\-]{2,60})", cm):
                    if "/_instance/" not in pm and pm not in paths_to_check:
                        paths_to_check.append(pm)

        probed: list[str] = []
        idx = 0
        while idx < len(paths_to_check) and len(probed) < 8:
            if counters["http_requests"] >= int(spec.budget.max_http_requests):
                break
            rel = paths_to_check[idx]
            idx += 1
            if rel in probed:
                continue
            r = self._safe_ctf_http_get_candidates(rel, spec, store, counters, origin=origin, base_prefix=base_prefix)
            if r.get("reason") == "forbidden_or_invalid_candidate":
                continue
            full_u = r.get("final_url") or rel
            probed.append(rel)
            if r.get("ok") and r.get("status") == 200 and r.get("body"):
                ev = store.store_evidence(spec.challenge_id, "web_route_response", full_u, r["body"][:4000])
                ev_ids.append(ev["evidence_id"])
                blobs.append((full_u, "http_discovered_route", r["body"]))
                hdr_txt = "\n".join(f"{k}: {v}" for k, v in r["headers"].items())
                blobs.append((f"{full_u} [headers]", "http_header_inspection", hdr_txt))
                if rel == "/robots.txt":
                    for ln in r["body"].splitlines():
                        if ln.lower().startswith(("disallow:", "allow:")):
                            val = ln.split(":", 1)[1].strip()
                            if val.startswith("/") and val != "/" and val not in paths_to_check:
                                paths_to_check.append(val)
        return blobs, ["python3:urllib"], ev_ids, f"Probed {len(probed)} authorized routes ({', '.join(probed[:5])})."

    # -- Crypto Strategies (CyberChef-compatible multi-layer transforms) --
    @staticmethod
    def _is_mostly_printable(s: str) -> bool:
        if not s or len(s) < 4:
            return False
        good = sum(1 for ch in s if ch in "\r\n\t" or 32 <= ord(ch) <= 126)
        return (good / len(s)) >= 0.90

    def _try_b64_or_hex(self, token: str) -> str:
        t = token.strip()
        # Hex check
        if len(t) >= 12 and len(t) % 2 == 0 and re.fullmatch(r"[0-9a-fA-F]+", t):
            try:
                raw = bytes.fromhex(t).decode("utf-8", errors="strict")
                if self._is_mostly_printable(raw):
                    return raw
            except Exception:
                pass
        # Base64 / URL-safe Base64
        if len(t) >= 12 and re.fullmatch(r"[A-Za-z0-9+/=_-]+", t):
            pad = t + ("=" * ((4 - len(t) % 4) % 4))
            for fn in (base64.b64decode, base64.urlsafe_b64decode):
                try:
                    raw = fn(pad).decode("utf-8", errors="strict")
                    if self._is_mostly_printable(raw) and raw != t:
                        return raw
                except Exception:
                    pass
        # Base32
        if len(t) >= 16 and re.fullmatch(r"[A-Z2-7=]+", t):
            pad = t + ("=" * ((8 - len(t) % 8) % 8))
            try:
                raw = base64.b32decode(pad).decode("utf-8", errors="strict")
                if self._is_mostly_printable(raw) and raw != t:
                    return raw
            except Exception:
                pass
        return ""

    def _strat_crypto_multi_decode(self, spec: CTFChallengeSpec, prior_blobs: list[tuple[str, str, str]], store: CTFMemoryStore):
        blobs: list[tuple[str, str, str]] = []
        ev_ids: list[str] = []
        seen_decoded: set[str] = set()

        for src, _, txt in prior_blobs[:12]:
            # Extract candidate encoded tokens & whole-line encoded blocks
            candidates_raw = [txt.strip()] + re.findall(r"[A-Za-z0-9+/=_-]{16,400}", txt)
            for item in candidates_raw[:25]:
                cur = item
                chain: list[str] = []
                for _depth in range(5):
                    dec = self._try_b64_or_hex(cur)
                    if not dec or dec == cur:
                        break
                    chain.append("decode")
                    cur = dec
                if chain and cur not in seen_decoded:
                    seen_decoded.add(cur)
                    ev = store.store_evidence(spec.challenge_id, "crypto_decode", src, cur)
                    ev_ids.append(ev["evidence_id"])
                    blobs.append((f"{src} -> multi_decode({len(chain)}x)", "crypto_multi_layer_decode", cur))
        return blobs, ["python3:crypto_decode"], ev_ids, f"Decoded {len(blobs)} layered encoding payload(s)."

    def _strat_crypto_caesar_sweep(self, spec: CTFChallengeSpec, prior_blobs: list[tuple[str, str, str]], store: CTFMemoryStore):
        blobs: list[tuple[str, str, str]] = []
        ev_ids: list[str] = []

        def _caesar(s: str, shift: int) -> str:
            out = []
            for ch in s:
                if "a" <= ch <= "z":
                    out.append(chr((ord(ch) - 97 + shift) % 26 + 97))
                elif "A" <= ch <= "Z":
                    out.append(chr((ord(ch) - 65 + shift) % 26 + 65))
                else:
                    out.append(ch)
            return "".join(out)

        for src, _, txt in prior_blobs[:10]:
            sample = txt[:8192]
            for sh in range(1, 26):
                shifted = _caesar(sample, sh)
                if self.flag_detector.extract_candidates(
                    challenge_id=spec.challenge_id,
                    text=shifted,
                    flag_formats=spec.flag_formats,
                    source_location=src,
                    discovery_method=f"caesar_shift_{sh}",
                ):
                    ev = store.store_evidence(spec.challenge_id, f"caesar_shift_{sh}", src, shifted[:2000])
                    ev_ids.append(ev["evidence_id"])
                    blobs.append((f"{src} [caesar+{sh}]", f"crypto_caesar_shift_{sh}", shifted))
                    break
        return blobs, ["python3:caesar_sweep"], ev_ids, f"Tested 25 Caesar/ROT shifts; matched {len(blobs)} candidate stream(s)."

    def _strat_crypto_xor_rsa(self, spec: CTFChallengeSpec, inspection: dict[str, Any], prior_blobs: list[tuple[str, str, str]], store: CTFMemoryStore):
        blobs: list[tuple[str, str, str]] = []
        ev_ids: list[str] = []
        # 1. Single-byte XOR sweep over hex tokens & raw small files
        hex_chunks: list[tuple[str, bytes]] = []
        for src, _, txt in prior_blobs[:10]:
            for hx in re.findall(r"\b[0-9a-fA-F]{16,400}\b", txt):
                if len(hx) % 2 == 0:
                    try:
                        hex_chunks.append((src, bytes.fromhex(hx)))
                    except Exception:
                        pass
        for art in inspection.get("artifacts") or []:
            if art["size_bytes"] <= 4096 and art["signature_kind"] in ("unknown_binary", "ascii_text"):
                hex_chunks.append((art["name"], Path(art["path"]).read_bytes()))

        for src, raw_b in hex_chunks[:12]:
            for key in range(1, 256):
                xored = bytes(b ^ key for b in raw_b)
                try:
                    dec = xored.decode("ascii")
                except Exception:
                    continue
                if self._is_mostly_printable(dec) and self.flag_detector.extract_candidates(
                    challenge_id=spec.challenge_id,
                    text=dec,
                    flag_formats=spec.flag_formats,
                    source_location=src,
                    discovery_method=f"xor_key_0x{key:02x}",
                ):
                    ev = store.store_evidence(spec.challenge_id, f"xor_0x{key:02x}", src, dec)
                    ev_ids.append(ev["evidence_id"])
                    blobs.append((f"{src} [xor=0x{key:02x}]", f"crypto_single_byte_xor_0x{key:02x}", dec))
                    break

        # 2. Small-modulus / small-e RSA check (e.g. n < 10^12 or e=3 integer cube root)
        for src, _, txt in prior_blobs[:8]:
            m_n = re.search(r"\bn\s*[:=]\s*(\d+)", txt, re.I)
            m_e = re.search(r"\be\s*[:=]\s*(\d+)", txt, re.I)
            m_c = re.search(r"\bc\s*[:=]\s*(\d+)", txt, re.I)
            if m_n and m_e and m_c:
                n_v, e_v, c_v = int(m_n.group(1)), int(m_e.group(1)), int(m_c.group(1))
                pt_bytes = b""
                # Small-e unpadded cube root check
                if e_v == 3:
                    lo, hi = 0, c_v
                    while lo < hi:
                        mid = (lo + hi) // 2
                        if mid ** 3 < c_v:
                            lo = mid + 1
                        else:
                            hi = mid
                    if lo ** 3 == c_v:
                        pt_bytes = lo.to_bytes((lo.bit_length() + 7) // 8, "big")
                # Small trial-factorization check (n < 10^10)
                if not pt_bytes and n_v < 10**10:
                    p_f = 0
                    for d in range(2, int(math.isqrt(n_v)) + 1):
                        if n_v % d == 0:
                            p_f = d
                            break
                    if p_f:
                        q_f = n_v // p_f
                        phi = (p_f - 1) * (q_f - 1)
                        try:
                            d_priv = pow(e_v, -1, phi)
                            m_int = pow(c_v, d_priv, n_v)
                            pt_bytes = m_int.to_bytes((m_int.bit_length() + 7) // 8, "big")
                        except Exception:
                            pass
                if pt_bytes:
                    pt_s = pt_bytes.decode("utf-8", errors="ignore")
                    ev = store.store_evidence(spec.challenge_id, "crypto_rsa_recover", src, pt_s)
                    ev_ids.append(ev["evidence_id"])
                    blobs.append((f"{src} [rsa_recover]", "crypto_rsa_small_param", pt_s))
        return blobs, ["python3:xor_rsa"], ev_ids, f"XOR/RSA analysis yielded {len(blobs)} decoded candidate(s)."

    # -- Forensics Strategies (Real `strings`, `exiftool`, `binwalk` + EOF trailer & archive carving) --
    def _strat_forensics_strings_eof(self, spec: CTFChallengeSpec, inspection: dict[str, Any], store: CTFMemoryStore, task_id: str, sid: str, counters: dict[str, int]):
        blobs: list[tuple[str, str, str]] = []
        used_tools: list[str] = []
        ev_ids: list[str] = []
        for art in inspection.get("artifacts") or []:
            p = Path(art["path"])
            # 1. Run real `strings`
            if counters["tool_calls"] < spec.budget.max_tool_calls:
                counters["tool_calls"] += 1
                sr = self.tools.run_safe_tool(tool_name="strings", args=["-n", "6", str(p)], store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget)
                if sr.get("ok"):
                    used_tools.append("strings")
                    ev_ids.append(sr["evidence_id"])
                    blobs.append((f"{art['name']} [strings]", "tool_strings_extract", sr["stdout"]))
            # 2. Run real `exiftool` if installed
            if counters["tool_calls"] < spec.budget.max_tool_calls and self.tools.discover_tools()["tools"].get("exiftool", {}).get("installed"):
                counters["tool_calls"] += 1
                er = self.tools.run_safe_tool(tool_name="exiftool", args=[str(p)], store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget)
                if er.get("ok"):
                    used_tools.append("exiftool")
                    ev_ids.append(er["evidence_id"])
                    blobs.append((f"{art['name']} [exiftool]", "tool_exiftool_metadata", er["stdout"]))
            # 3. Extract appended EOF trailer bytes directly
            raw = p.read_bytes()
            if art.get("has_eof_trailer") and art.get("eof_offset"):
                trailer = raw[int(art["eof_offset"]):]
                t_txt = trailer.decode("utf-8", errors="ignore")
                ev = store.store_evidence(spec.challenge_id, "forensics_eof_trailer", art["name"], t_txt[:4000])
                ev_ids.append(ev["evidence_id"])
                blobs.append((f"{art['name']} [eof_offset={art['eof_offset']}]", "forensics_eof_trailer_extract", t_txt))
                used_tools.append("python3:eof_inspect")
        return blobs, used_tools, ev_ids, f"Ran static forensics ({', '.join(sorted(set(used_tools)))}) on {len(inspection.get('artifacts') or [])} artifact(s)."

    def _strat_forensics_carve(self, spec: CTFChallengeSpec, inspection: dict[str, Any], store: CTFMemoryStore, task_id: str, sid: str, counters: dict[str, int]):
        blobs: list[tuple[str, str, str]] = []
        used_tools: list[str] = []
        ev_ids: list[str] = []
        for art in inspection.get("artifacts") or []:
            p = Path(art["path"])
            if counters["tool_calls"] < spec.budget.max_tool_calls and self.tools.discover_tools()["tools"].get("binwalk", {}).get("installed"):
                counters["tool_calls"] += 1
                br = self.tools.run_safe_tool(tool_name="binwalk", args=[str(p)], store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget)
                if br.get("ok"):
                    used_tools.append("binwalk")
                    ev_ids.append(br["evidence_id"])
            raw = p.read_bytes()
            # Carve embedded ZIP archive safely in-memory (Zip-slip impossible since never written to disk!)
            pk_idx = raw.find(b"PK\x03\x04")
            if pk_idx != -1:
                try:
                    with zipfile.ZipFile(io.BytesIO(raw[pk_idx:])) as zf:
                        for info in zf.infolist()[:10]:
                            if info.file_size <= 65536 and not info.is_dir():
                                ztxt = zf.read(info).decode("utf-8", errors="ignore")
                                ev = store.store_evidence(spec.challenge_id, "forensics_zip_carve", f"{art['name']}:{info.filename}", ztxt[:4000])
                                ev_ids.append(ev["evidence_id"])
                                blobs.append((f"{art['name']}!{info.filename}", "forensics_embedded_zip_extract", ztxt))
                                used_tools.append("python3:zipfile")
                except Exception:
                    pass
            # Carve embedded gzip
            gz_idx = raw.find(b"\x1f\x8b\x08")
            if gz_idx != -1:
                try:
                    gtxt = gzip.decompress(raw[gz_idx:]).decode("utf-8", errors="ignore")
                    ev = store.store_evidence(spec.challenge_id, "forensics_gzip_carve", art["name"], gtxt[:4000])
                    ev_ids.append(ev["evidence_id"])
                    blobs.append((f"{art['name']} [gzip@{gz_idx}]", "forensics_embedded_gzip_extract", gtxt))
                    used_tools.append("python3:gzip")
                except Exception:
                    pass
        return blobs, used_tools, ev_ids, f"Carved {len(blobs)} embedded stream(s)."

    # -- Steganography Strategies (Metadata, PNG chunks, EOF, pure-Python BMP/PNG LSB) --
    def _strat_stego_meta_chunks(self, spec: CTFChallengeSpec, inspection: dict[str, Any], store: CTFMemoryStore, task_id: str, sid: str, counters: dict[str, int]):
        blobs, used_tools, ev_ids, note = self._strat_forensics_strings_eof(spec, inspection, store, task_id, sid, counters)
        for art in inspection.get("artifacts") or []:
            p = Path(art["path"])
            raw = p.read_bytes()
            if raw.startswith(b"\x89PNG\r\n\x1a\n"):
                pos = 8
                while pos + 8 <= len(raw):
                    clen = struct.unpack(">I", raw[pos:pos + 4])[0]
                    ctype = raw[pos + 4:pos + 8]
                    cdata = raw[pos + 8:pos + 8 + clen]
                    pos += 12 + clen
                    if ctype in (b"tEXt", b"iTXt"):
                        txt = cdata.replace(b"\x00", b": ").decode("utf-8", errors="ignore")
                        ev = store.store_evidence(spec.challenge_id, "stego_png_chunk", f"{art['name']}:{ctype.decode()}", txt)
                        ev_ids.append(ev["evidence_id"])
                        blobs.append((f"{art['name']} [{ctype.decode()}]", "stego_png_text_chunk", txt))
                        used_tools.append("python3:png_chunks")
                    elif ctype == b"zTXt" and b"\x00" in cdata:
                        try:
                            k, rest = cdata.split(b"\x00", 1)
                            txt = f"{k.decode('latin1')}: {zlib.decompress(rest[1:]).decode('utf-8', errors='ignore')}"
                            ev = store.store_evidence(spec.challenge_id, "stego_png_ztxt", art["name"], txt)
                            ev_ids.append(ev["evidence_id"])
                            blobs.append((f"{art['name']} [zTXt]", "stego_png_ztxt_chunk", txt))
                            used_tools.append("python3:png_chunks")
                        except Exception:
                            pass
                    if ctype == b"IEND":
                        break
        return blobs, used_tools, ev_ids, f"Inspected image metadata/chunks/EOF ({len(blobs)} extracts)."

    def _strat_stego_lsb(self, spec: CTFChallengeSpec, inspection: dict[str, Any], store: CTFMemoryStore):
        blobs: list[tuple[str, str, str]] = []
        used_tools: list[str] = []
        ev_ids: list[str] = []
        for art in inspection.get("artifacts") or []:
            p = Path(art["path"])
            raw = p.read_bytes()
            pixel_bytes: bytes = b""
            # 1. Pure-Python BMP pixel extraction (offset at bytes 10..14)
            if raw.startswith(b"BM") and len(raw) > 54:
                pix_off = struct.unpack("<I", raw[10:14])[0]
                if pix_off < len(raw):
                    pixel_bytes = raw[pix_off:]
                    used_tools.append("python3:bmp_lsb")
            # 2. PIL PNG RGB pixel extraction if Pillow installed
            elif raw.startswith(b"\x89PNG\r\n\x1a\n"):
                try:
                    from PIL import Image
                    im = Image.open(p).convert("RGB")
                    pixel_bytes = im.tobytes()
                    used_tools.append("python3:PIL_lsb")
                except Exception:
                    pass
            if pixel_bytes:
                bits = [b & 1 for b in pixel_bytes[:8192]]
                chars = bytearray()
                for i in range(0, len(bits) - 7, 8):
                    val = 0
                    for j in range(8):
                        val = (val << 1) | bits[i + j]
                    if val == 0 and len(chars) >= 8:
                        break
                    if 32 <= val <= 126 or val in (9, 10, 13):
                        chars.append(val)
                    elif len(chars) >= 12:
                        break
                lsb_txt = chars.decode("ascii", errors="ignore").strip()
                if len(lsb_txt) >= 6:
                    ev = store.store_evidence(spec.challenge_id, "stego_lsb", art["name"], lsb_txt[:2000])
                    ev_ids.append(ev["evidence_id"])
                    blobs.append((f"{art['name']} [RGB_LSB]", "stego_rgb_lsb_extract", lsb_txt))
        return blobs, used_tools, ev_ids, f"LSB bitstream scan yielded {len(blobs)} printable payload(s)."

    # -- Reverse Engineering & Binary Static Analysis (ZERO Host Binary Execution!) --
    def _strat_re_static_inspect(self, spec: CTFChallengeSpec, inspection: dict[str, Any], store: CTFMemoryStore, task_id: str, sid: str, counters: dict[str, int]):
        blobs: list[tuple[str, str, str]] = []
        used_tools: list[str] = []
        ev_ids: list[str] = []
        inv = self.tools.discover_tools()["tools"]
        for art in inspection.get("artifacts") or []:
            p = Path(art["path"])
            for tname, targs in (
                ("strings", ["-n", "6", str(p)]),
                ("readelf", ["-hS", str(p)]),
                ("nm", ["-C", str(p)]),
                ("objdump", ["-d", "-M", "intel", str(p)]),
                ("checksec", [f"--file={p}"]),
            ):
                if counters["tool_calls"] >= spec.budget.max_tool_calls:
                    break
                if not inv.get(tname, {}).get("installed"):
                    continue
                if tname in ("readelf", "nm", "objdump", "checksec") and art["signature_kind"] != "elf_binary":
                    continue
                counters["tool_calls"] += 1
                res = self.tools.run_safe_tool(tool_name=tname, args=targs, store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget)
                used_tools.append(tname)
                if res.get("evidence_id"):
                    ev_ids.append(res["evidence_id"])
                if res.get("stdout"):
                    blobs.append((f"{art['name']} [{tname}]", f"re_static_{tname}", res["stdout"]))
        return blobs, used_tools, ev_ids, f"Executed static RE analysis ({', '.join(sorted(set(used_tools)))}); zero untrusted host execution."

    def _strat_re_deobfuscate(self, spec: CTFChallengeSpec, inspection: dict[str, Any], prior_blobs: list[tuple[str, str, str]], store: CTFMemoryStore):
        blobs: list[tuple[str, str, str]] = []
        ev_ids: list[str] = []
        # 1. Scan ELF .rodata / .data sections or raw bytes for single-byte XORed flag prefixes
        flag_prefixes = [b"flag{", b"CTF{", b"FLAG{"]
        for pat in spec.flag_formats:
            m_p = re.match(r"^([A-Za-z0-9_]+)\\\{", pat)
            if m_p:
                flag_prefixes.append((m_p.group(1) + "{").encode("ascii"))

        for art in inspection.get("artifacts") or []:
            raw = Path(art["path"]).read_bytes()[:262144]
            # Check integer/byte array patterns in source scripts (e.g. [0x3c, 0x36, ...])
            if art.get("is_text"):
                txt = raw.decode("utf-8", errors="ignore")
                for arr_m in re.findall(r"\[((?:\s*(?:0x[0-9a-fA-F]+|\d+)\s*,){6,120}\s*(?:0x[0-9a-fA-F]+|\d+)\s*)\]", txt):
                    try:
                        nums = [int(x.strip(), 0) for x in arr_m.split(",") if x.strip()]
                        if all(0 <= n <= 255 for n in nums):
                            arr_b = bytes(nums)
                            for k in range(0, 256):
                                dec = bytes(b ^ k for b in arr_b).decode("ascii", errors="ignore")
                                if self._is_mostly_printable(dec) and any(p.decode("ascii") in dec for p in flag_prefixes):
                                    ev = store.store_evidence(spec.challenge_id, "re_array_xor_decode", art["name"], dec)
                                    ev_ids.append(ev["evidence_id"])
                                    blobs.append((f"{art['name']} [byte_array^0x{k:02x}]", f"re_static_xor_deobfuscate_0x{k:02x}", dec))
                                    break
                    except Exception:
                        pass
            # Binary sliding-window single-byte XOR prefix search across .rodata/binary bytes!
            for pref in flag_prefixes:
                for key in range(1, 256):
                    enc_pref = bytes(b ^ key for b in pref)
                    idx = raw.find(enc_pref)
                    if idx != -1:
                        chunk = raw[idx:idx + 128]
                        dec_bytes = bytearray()
                        for b in chunk:
                            v = b ^ key
                            if 32 <= v <= 126:
                                dec_bytes.append(v)
                                if v == ord("}"):
                                    break
                            else:
                                break
                        dec_s = dec_bytes.decode("ascii", errors="ignore")
                        if dec_s.endswith("}") and len(dec_s) >= len(pref) + 3:
                            ev = store.store_evidence(spec.challenge_id, f"re_rodata_xor_0x{key:02x}", art["name"], dec_s)
                            ev_ids.append(ev["evidence_id"])
                            blobs.append((f"{art['name']} [offset=0x{idx:x} xor=0x{key:02x}]", f"re_static_rodata_xor_0x{key:02x}", dec_s))
                            break
        return blobs, ["python3:re_static_deobfuscate"], ev_ids, f"Static RE deobfuscation recovered {len(blobs)} candidate string(s)."

    # -- Network PCAP Analysis (`tshark` + pure-Python deep PCAP/PCAPNG analyzer) --
    def _strat_net_tshark(self, spec: CTFChallengeSpec, inspection: dict[str, Any], store: CTFMemoryStore, task_id: str, sid: str, counters: dict[str, int]):
        blobs: list[tuple[str, str, str]] = []
        used_tools: list[str] = []
        ev_ids: list[str] = []
        tshark_ok = bool(self.tools.discover_tools()["tools"].get("tshark", {}).get("installed"))
        for art in inspection.get("artifacts") or []:
            if art["signature_kind"] not in ("pcap_le", "pcap_be", "pcapng"):
                continue
            p = Path(art["path"])
            if tshark_ok:
                for args in (
                    ["-r", str(p), "-T", "fields", "-e", "http.request.full_uri", "-e", "http.file_data", "-e", "dns.qry.name", "-e", "data.text", "-e", "data.data", "-e", "udp.payload", "-e", "tcp.payload"],
                    ["-r", str(p), "-q", "-z", "io,phs"],
                ):
                    if counters["tool_calls"] >= spec.budget.max_tool_calls:
                        break
                    counters["tool_calls"] += 1
                    tr = self.tools.run_safe_tool(tool_name="tshark", args=args, store=store, challenge_id=spec.challenge_id, task_id=task_id, specialist_id=sid, budget=spec.budget)
                    used_tools.append("tshark")
                    if tr.get("evidence_id"):
                        ev_ids.append(tr["evidence_id"])
                    if tr.get("stdout"):
                        blobs.append((f"{art['name']} [tshark]", "net_tshark_extract", tr["stdout"]))
                        for tok in re.findall(r"\b(?:[0-9a-fA-F]{2}:?){8,256}\b", tr["stdout"]):
                            hx = tok.replace(":", "")
                            if len(hx) % 2 == 0:
                                try:
                                    dec = bytes.fromhex(hx).decode("utf-8", errors="ignore")
                                    if any(c.isprintable() for c in dec):
                                        blobs.append((f"{art['name']} [tshark_payload_hex]", "net_tshark_hex_payload", dec))
                                except Exception:
                                    pass
            try:
                from intelligence.category_analyzers import analyze_pcap_deep
                pcap_res = analyze_pcap_deep(p.read_bytes(), p.name)
                if pcap_res.get("ok"):
                    used_tools.append("category_analyzers:pcap_deep")
                    if pcap_res.get("observations"):
                        ev = store.store_evidence(spec.challenge_id, "net_pcap_deep", p.name, json.dumps(pcap_res["observations"])[:1500])
                        ev_ids.append(ev["evidence_id"])
                    blobs.extend(pcap_res.get("blobs") or [])
            except Exception:
                pass
        return blobs, used_tools, ev_ids, f"Executed PCAP extraction ({', '.join(sorted(set(used_tools))) or 'none'}) across PCAP artifacts ({len(blobs)} outputs)."

    # -- Phase 4.9 Enhanced Pro CTF Strategies (delegating to ctf_solvers_pro) --
    def _strat_web_jwt_source_api(self, spec: CTFChallengeSpec, inspection: dict[str, Any], prior_blobs: list[tuple[str, str, str]], store: CTFMemoryStore, task_id: str, sid: str, counters: dict[str, int]):
        from .ctf_solvers_pro import decode_jwt_token, harvest_web_artifacts, recursive_decode_text
        blobs: list[tuple[str, str, str]] = []
        used_tools = ["ctf_web_jwt_auditor"]
        ev_ids: list[str] = []

        # Audit authorized common web CTF endpoints if target_url is supplied (RFC 3986-first + 404 fallback)
        if spec.target_url:
            from .web_ctf_investigator import _compute_origin_and_prefix
            origin, base_prefix = _compute_origin_and_prefix(spec.target_url)
            probe_paths = ("/sitemap.xml", "/.well-known/security.txt", "/flag", "/secret", "/api", "/.env")
            for ep in probe_paths:
                if counters["http_requests"] >= int(spec.budget.max_http_requests):
                    break
                r = self._safe_ctf_http_get_candidates(ep, spec, store, counters, origin=origin, base_prefix=base_prefix)
                if r.get("ok") and r.get("status", 0) in (200, 206):
                    full_ep = r.get("final_url") or ep
                    body = str(r.get("body") or "")
                    if body.strip():
                        ev = store.store_evidence(spec.challenge_id, f"web_probe_{ep.strip('/').replace('/','_') or 'root'}", full_ep, body[:4000])
                        ev_ids.append(ev["evidence_id"])
                        blobs.append((f"HTTP {ep}", "web_jwt_source_api_audit", body[:8000]))

        # Harvest HTML comments, JS comments, endpoints, and JWTs across all prior blobs & text artifacts
        texts = [spec.description] + [b[2] for b in (prior_blobs[:10] + prior_blobs[-25:])]
        for ap in spec.artifact_paths:
            p = Path(ap)
            if p.is_file() and p.stat().st_size <= 512000:
                texts.append(p.read_text(encoding="utf-8", errors="ignore"))
        for idx, txt in enumerate(texts):
            if not txt:
                continue
            h = harvest_web_artifacts(txt)
            for j in h["jwts"]:
                blobs.append((f"jwt_decoded_{idx}", "web_jwt_decode", j["raw_decoded"]))
            for c in h["html_comments"] + h["js_comments"]:
                blobs.append((f"web_comment_{idx}", "web_comment_extract", c))
                for dec in recursive_decode_text(c, max_depth=3, max_nodes=20)[:3]:
                    if dec["has_flag_hint"]:
                        blobs.append((f"web_comment_decoded:{dec['chain']}", "web_jwt_source_api_audit", dec["decoded"]))
        return blobs, used_tools, ev_ids, f"Pro Web CTF audit inspected endpoints, comments & JWTs ({len(blobs)} outputs)."

    def _strat_web_ctf_deep_surface_audit(self, spec: CTFChallengeSpec, inspection: dict[str, Any], prior_blobs: list[tuple[str, str, str]], store: CTFMemoryStore, counters: dict[str, int]):
        from .ctf_solvers_pro import audit_web_ctf_artifacts, recursive_decode_text
        blobs: list[tuple[str, str, str]] = []
        used_tools = ["ctf_web_deep_surface_auditor"]
        ev_ids: list[str] = []
        findings_summary: list[str] = []

        # Collect companion secret words from prior blobs / artifact files for JWT weak-secret verification
        extra_secs: list[str] = []
        texts: list[tuple[str, str]] = [("description", spec.description)]
        for src, _, content in (prior_blobs[:10] + prior_blobs[-25:]):
            if content:
                texts.append((src, content))
        for ap in spec.artifact_paths:
            p = Path(ap)
            if p.is_file() and p.stat().st_size <= 512000:
                txt = p.read_text(encoding="utf-8", errors="ignore")
                if txt.strip():
                    texts.append((p.name, txt))
                    for m in re.finditer(r"(?:secret|jwt_key|key|password)\s*[:=]\s*['\"]?([A-Za-z0-9_!@#$%^&*\-.]{3,48})", txt, re.I):
                        extra_secs.append(m.group(1))

        # Safe bounded HTTP surface discovery (OpenAPI, GraphQL schema, JS source maps, debug headers)
        discovered_eps: list[str] = []
        if spec.target_url:
            from .web_ctf_investigator import _FORBIDDEN_SUBPATHS, _compute_origin_and_prefix, _resolve_candidate_urls
            origin, base_prefix = _compute_origin_and_prefix(spec.target_url)
            surface_paths = ["/openapi.json", "/swagger.json", "/graphql", "/api/debug", "/api/config", "/app.js.map", "/main.js.map"]
            for ep in surface_paths:
                if counters["http_requests"] >= int(spec.budget.max_http_requests):
                    break
                r = self._safe_ctf_http_get_candidates(ep, spec, store, counters, origin=origin, base_prefix=base_prefix)
                if r.get("ok") and r.get("status", 0) in (200, 206):
                    full_ep = r.get("final_url") or ep
                    body = str(r.get("body") or "")
                    hdr_txt = "\n".join(f"{k}: {v}" for k, v in (r.get("headers") or {}).items())
                    ev = store.store_evidence(spec.challenge_id, "web_surface_probe", full_ep, f"{hdr_txt}\n\n{body[:3000]}")
                    ev_ids.append(ev["evidence_id"])
                    blobs.append((full_ep, "web_ctf_deep_surface_audit", f"{hdr_txt}\n{body[:8000]}"))
                    texts.append((full_ep, f"{hdr_txt}\n{body[:8000]}"))
                elif ep == "/graphql" and counters["http_requests"] < int(spec.budget.max_http_requests) and self._active_http_opener is not None:
                    # Bounded POST introspection check on local/authorized GraphQL endpoint with 404 fallback
                    for g_url in _resolve_candidate_urls(ep, spec.target_url, origin, base_prefix):
                        if counters["http_requests"] >= int(spec.budget.max_http_requests):
                            break
                        if any(f in g_url for f in _FORBIDDEN_SUBPATHS):
                            continue
                        ok_sc, _ = spec.scope.is_url_authorized(g_url)
                        if not ok_sc:
                            continue
                        counters["http_requests"] += 1
                        g_status = 0
                        try:
                            g_req = urllib.request.Request(
                                g_url,
                                data=json.dumps({"query": "{__schema{types{name}}}"}).encode("utf-8"),
                                headers={"Content-Type": "application/json", "Connection": "close"},
                                method="POST",
                            )
                            with self._active_http_opener.open(g_req, timeout=5) as gr:
                                g_status = gr.status
                                g_body = gr.read(32768).decode("utf-8", errors="ignore")
                                if g_body.strip():
                                    ev = store.store_evidence(spec.challenge_id, "web_graphql_introspection", g_url, g_body[:3000])
                                    ev_ids.append(ev["evidence_id"])
                                    blobs.append((f"{g_url} [graphql]", "web_graphql_introspection", g_body[:8000]))
                                    texts.append((g_url, g_body[:8000]))
                        except urllib.error.HTTPError as he:
                            g_status = he.code
                        except Exception:
                            pass
                        if g_status != 404:
                            break

        for src, txt in list(dict.fromkeys(texts[:10] + texts[-35:])):
            if not txt:
                continue
            audit = audit_web_ctf_artifacts(txt, extra_secrets=tuple(extra_secs[:15]))
            for sf in audit.get("security_findings") or []:
                findings_summary.append(sf)
            for lbl, sec_val in audit.get("decoded_secrets") or []:
                ev = store.store_evidence(spec.challenge_id, "web_surface_secret", src, f"{lbl}: {sec_val[:600]}")
                ev_ids.append(ev["evidence_id"])
                blobs.append((f"{src} [{lbl}]", f"web_surface:{lbl}", sec_val))
                for dec in recursive_decode_text(sec_val, max_depth=4, max_nodes=40)[:8]:
                    if dec["has_flag_hint"]:
                        blobs.append((f"{src} [{lbl}->{dec['chain']}]", "web_surface_decode", dec["decoded"]))
            for js_m in re.finditer(r"""atob\(\s*["']([A-Za-z0-9+/=]+)["']\s*\)""", txt):
                try:
                    jdec = base64.b64decode(js_m.group(1)).decode("utf-8", errors="ignore")
                    blobs.append((f"{src} [js_atob]", "web_js_atob_decode", jdec))
                except Exception:
                    pass
            for ep in audit.get("endpoints") or []:
                if ep not in discovered_eps and ep.startswith("/"):
                    discovered_eps.append(ep)

        # Follow newly uncovered OpenAPI/JS endpoints within remaining HTTP budget
        if spec.target_url and discovered_eps:
            from .web_ctf_investigator import _compute_origin_and_prefix
            origin, base_prefix = _compute_origin_and_prefix(spec.target_url)
            for ep in discovered_eps[:6]:
                if counters["http_requests"] >= int(spec.budget.max_http_requests):
                    break
                r = self._safe_ctf_http_get_candidates(ep, spec, store, counters, origin=origin, base_prefix=base_prefix)
                if r.get("ok") and r.get("status", 0) in (200, 206) and r.get("body"):
                    full_ep = r.get("final_url") or ep
                    body = str(r["body"])
                    ev = store.store_evidence(spec.challenge_id, "web_discovered_api_route", full_ep, body[:3000])
                    ev_ids.append(ev["evidence_id"])
                    blobs.append((full_ep, "web_openapi_route_probe", body[:8000]))
                    sub_audit = audit_web_ctf_artifacts(body, extra_secrets=tuple(extra_secs[:15]))
                    for j in sub_audit.get("jwts") or []:
                        blobs.append((f"{full_ep} [jwt]", "web_openapi_jwt_decode", j["raw_decoded"]))
                    for lbl, sec_val in sub_audit.get("decoded_secrets") or []:
                        blobs.append((f"{full_ep} [{lbl}]", f"web_openapi:{lbl}", sec_val))

        return blobs, used_tools, ev_ids, f"Deep Web CTF surface audit checked OpenAPI/GraphQL/JWT/sourcemap ({len(blobs)} outputs, findings={sorted(set(findings_summary))[:5]})."

    def _strat_multifile_cross_correlate(self, spec: CTFChallengeSpec, inspection: dict[str, Any], store: CTFMemoryStore):
        from .ctf_solvers_pro import correlate_multi_file_secrets
        used_tools = ["ctf_multifile_correlator"]
        ev_ids: list[str] = []
        blobs = correlate_multi_file_secrets(spec.artifact_paths)
        for src, meth, content in blobs:
            ev = store.store_evidence(spec.challenge_id, meth, src, content[:2000])
            ev_ids.append(ev["evidence_id"])
        return blobs, used_tools, ev_ids, f"Multi-file cross-correlation evaluated {len(spec.artifact_paths)} artifact(s) ({len(blobs)} match(es))."

    def _strat_crypto_pro_suite(self, spec: CTFChallengeSpec, inspection: dict[str, Any], prior_blobs: list[tuple[str, str, str]], store: CTFMemoryStore):
        from .ctf_solvers_pro import parse_rsa_params_from_text, recursive_decode_text, solve_weak_rsa, vigenere_crib_solve, vigenere_decrypt, xor_crib_solve
        blobs: list[tuple[str, str, str]] = []
        used_tools = ["ctf_crypto_pro_suite"]
        ev_ids: list[str] = []

        # Collect text and raw byte candidates from description, prior blobs, and artifacts
        text_sources: list[tuple[str, str]] = []
        if spec.description:
            text_sources.append(("description", spec.description))
        for src, _, content in (prior_blobs[:10] + prior_blobs[-25:]):
            if content:
                text_sources.append((src, content))
        raw_sources: list[tuple[str, bytes]] = []
        for ap in spec.artifact_paths:
            p = Path(ap)
            if p.is_file() and p.stat().st_size <= 262144:
                raw = p.read_bytes()
                raw_sources.append((p.name, raw))
                txt = raw.decode("utf-8", errors="ignore")
                if txt.strip():
                    text_sources.append((p.name, txt))

        # 1. Recursive multi-layer decode (Base64/32/16/85/Hex/Binary/Decimal/Octal/Morse/ROT/Atbash/Rail-Fence)
        for src, txt in list(dict.fromkeys(text_sources[:8] + text_sources[-15:])):
            for item in recursive_decode_text(txt, max_depth=6, max_nodes=80)[:16]:
                method_tag = f"crypto_chain[{item['chain']}]"
                blobs.append((f"{src} ({item['chain']})", method_tag, item["decoded"]))
                if item["has_flag_hint"]:
                    ev = store.store_evidence(spec.challenge_id, "crypto_layered_decode", src, f"{item['chain']}: {item['decoded'][:500]}")
                    ev_ids.append(ev["evidence_id"])

            # Feed extracted archive text/binary members into raw_sources for XOR crib-dragging
            if 4 <= len(txt) <= 4096 and any(tag in src for tag in ("[zip[", "[tar:", "[gzip_content")):
                raw_sources.append((src, txt.encode("latin-1", errors="ignore")))

            # 2. Vigenere explicit key extraction + crib solver (only on non-substituted inputs to prevent cascading gibberish hallucinations)
            if not any(tag in src for tag in ("(vigenere_crib", "(vigenere_key", "(atbash)", "(caesar_", "(rot47)", "repeating_key_xor")):
                for km in re.finditer(r"\b(?:vigenere[_\s-]*key|keyword|key)\s*[:=]\s*['\"]?([A-Za-z]{2,32})['\"]?", txt, re.I):
                    vkey = km.group(1)
                    dec_full = vigenere_decrypt(txt, vkey)
                    blobs.append((f"{src} (vigenere_key:{vkey})", f"vigenere_key:{vkey}", dec_full))
                    for line in txt.splitlines():
                        m_ct = re.search(r"\b(?:ct|ciphertext|enc|encoded|payload|msg|message)\s*[:=]\s*(.+)", line, re.I)
                        if m_ct:
                            ct_val = m_ct.group(1).strip().strip("'\"")
                            blobs.append((f"{src} (vigenere_key:{vkey}:ct)", f"vigenere_key:{vkey}", vigenere_decrypt(ct_val, vkey)))
                for vh in vigenere_crib_solve(txt)[:3]:
                    blobs.append((f"{src} ({vh['method']})", vh["method"], vh["decoded"]))

            # 3. Hex-encoded XOR crib solver inside text files
            for hex_tok in re.findall(r"\b[0-9a-fA-F]{16,1024}\b", txt)[:6]:
                if len(hex_tok) % 2 == 0:
                    try:
                        raw_sources.append((f"{src}:hex", bytes.fromhex(hex_tok)))
                    except Exception:
                        pass

            # 4. Weak RSA parameter solver (small-e, Hastad broadcast, Fermat, Pollard rho, Wiener, common modulus)
            rsa_params = parse_rsa_params_from_text(txt)
            if all(k in rsa_params for k in ("c1", "n1", "c2", "n2", "c3", "n3")) and rsa_params.get("e", 3) == 3:
                from .ctf_solvers_pro import solve_hastad_broadcast_e3
                hres = solve_hastad_broadcast_e3([
                    (rsa_params["c1"], rsa_params["n1"]),
                    (rsa_params["c2"], rsa_params["n2"]),
                    (rsa_params["c3"], rsa_params["n3"]),
                ])
                if hres.get("solved") and hres.get("plaintext"):
                    ev = store.store_evidence(spec.challenge_id, "crypto_hastad_rsa", src, str(hres["plaintext"])[:400])
                    ev_ids.append(ev["evidence_id"])
                    blobs.append((f"{src} [RSA:hastad_e3]", "rsa_hastad_broadcast_e3", str(hres["plaintext"])))
            if ("c" in rsa_params and "e" in rsa_params) and ("n" in rsa_params or ("p" in rsa_params and "q" in rsa_params)):
                rsa_res = solve_weak_rsa(
                    n=rsa_params.get("n"),
                    e=rsa_params.get("e"),
                    c=rsa_params.get("c"),
                    p=rsa_params.get("p"),
                    q=rsa_params.get("q"),
                    e2=rsa_params.get("e2"),
                    c2=rsa_params.get("c2"),
                )
                if rsa_res.get("solved") and rsa_res.get("plaintext"):
                    ev = store.store_evidence(spec.challenge_id, "crypto_weak_rsa", src, json.dumps({k: str(v)[:180] for k, v in rsa_res.items()}))
                    ev_ids.append(ev["evidence_id"])
                    blobs.append((f"{src} [RSA:{rsa_res['attack']}]", f"rsa_{rsa_res['attack']}", str(rsa_res["plaintext"])))

        # 5. Single-byte & repeating-key XOR crib solver on raw bytes
        for src, raw in raw_sources[:10]:
            for xh in xor_crib_solve(raw)[:60]:
                ev = store.store_evidence(spec.challenge_id, "crypto_xor_crib", src, f"{xh['method']}: {xh['decoded'][:500]}")
                ev_ids.append(ev["evidence_id"])
                blobs.append((f"{src} [{xh['method']}]", xh["method"], xh["decoded"]))

        # 6. Extended category analyzers (AES companion-key, Base58, Baconian, Polybius, Affine, LCG)
        try:
            from intelligence.category_analyzers import analyze_crypto_artifacts
            ext_res = analyze_crypto_artifacts([t for _, t in text_sources[:20]], raw_sources[:10])
            if ext_res.get("ok"):
                used_tools.append("category_analyzers:crypto")
                if ext_res.get("observations"):
                    ev = store.store_evidence(spec.challenge_id, "crypto_extended_summary", "category_analyzers", json.dumps(ext_res["observations"])[:1500])
                    ev_ids.append(ev["evidence_id"])
                blobs.extend(ext_res.get("blobs") or [])
        except Exception:
            pass

        return blobs, used_tools, ev_ids, f"Pro Crypto Suite ran multi-layer decode, XOR crib, Vigenere & RSA attacks ({len(blobs)} outputs)."

    def _strat_stego_pro_advanced(self, spec: CTFChallengeSpec, inspection: dict[str, Any], store: CTFMemoryStore):
        from .ctf_solvers_pro import (
            decode_whitespace_stego,
            decode_zero_width_stego,
            extract_image_multichannel_lsb,
            extract_wav_lsb,
            parse_png_chunks,
        )
        blobs: list[tuple[str, str, str]] = []
        used_tools = ["ctf_stego_pro_suite"]
        ev_ids: list[str] = []

        for ap in spec.artifact_paths:
            p = Path(ap)
            if not p.is_file():
                continue
            raw = p.read_bytes()
            txt = raw.decode("utf-8", errors="ignore")

            # 1. Zero-width Unicode stego
            for zh in decode_zero_width_stego(txt):
                ev = store.store_evidence(spec.challenge_id, "stego_zero_width", p.name, f"{zh['method']}: {zh['decoded'][:500]}")
                ev_ids.append(ev["evidence_id"])
                blobs.append((f"{p.name} [{zh['method']}]", zh["method"], zh["decoded"]))

            # 2. Trailing whitespace stego
            for wh in decode_whitespace_stego(txt):
                ev = store.store_evidence(spec.challenge_id, "stego_whitespace", p.name, f"{wh['method']}: {wh['decoded'][:500]}")
                ev_ids.append(ev["evidence_id"])
                blobs.append((f"{p.name} [{wh['method']}]", wh["method"], wh["decoded"]))

            # 3. PNG chunks (tEXt / zTXt zlib / iTXt / EOF)
            if raw.startswith(b"\x89PNG\r\n\x1a\n"):
                for ch in parse_png_chunks(raw):
                    if ch.get("text"):
                        blobs.append((f"{p.name} [PNG:{ch['type']}]", f"png_chunk_{ch['type']}", str(ch["text"])))

            # 4. Multi-channel image LSB (RGB/R/G/B/BGR)
            if raw.startswith((b"\x89PNG\r\n\x1a\n", b"BM")):
                for lh in extract_image_multichannel_lsb(p):
                    ev = store.store_evidence(spec.challenge_id, f"stego_lsb_{lh['channel']}", p.name, lh["decoded"][:500])
                    ev_ids.append(ev["evidence_id"])
                    blobs.append((f"{p.name} [LSB:{lh['channel']}]", f"stego_lsb_{lh['channel']}", lh["decoded"]))

            # 5. WAV audio LSB
            if raw.startswith(b"RIFF") or p.suffix.lower() == ".wav":
                for aw in extract_wav_lsb(p):
                    ev = store.store_evidence(spec.challenge_id, "stego_wav_lsb", p.name, aw["decoded"][:500])
                    ev_ids.append(ev["evidence_id"])
                    blobs.append((f"{p.name} [WAV_LSB]", "stego_wav_lsb", aw["decoded"]))

            # 6. Extended category analyzers (PNG IHDR height-mismatch / LSB, WAV Goertzel Morse)
            try:
                from intelligence.category_analyzers import analyze_forensics_or_stego_artifact
                if raw.startswith((b"\x89PNG\r\n\x1a\n", b"RIFF")) or p.suffix.lower() in (".png", ".wav"):
                    st_res = analyze_forensics_or_stego_artifact(p)
                    if st_res.get("ok"):
                        used_tools.append("category_analyzers:stego")
                        if st_res.get("observations"):
                            ev = store.store_evidence(spec.challenge_id, "stego_extended_summary", p.name, json.dumps(st_res["observations"])[:1500])
                            ev_ids.append(ev["evidence_id"])
                        blobs.extend(st_res.get("blobs") or [])
            except Exception:
                pass

        return blobs, used_tools, ev_ids, f"Pro Stego Suite inspected zero-width, whitespace, PNG chunks, multi-LSB & WAV ({len(blobs)} outputs)."

    def _strat_forensics_pro_deep(self, spec: CTFChallengeSpec, inspection: dict[str, Any], store: CTFMemoryStore):
        from .ctf_solvers_pro import extract_forensics_deep
        blobs: list[tuple[str, str, str]] = []
        used_tools = ["ctf_forensics_pro_suite"]
        ev_ids: list[str] = []

        for ap in spec.artifact_paths:
            p = Path(ap)
            if p.is_file():
                res = extract_forensics_deep(p)
                if res.get("findings"):
                    ev = store.store_evidence(spec.challenge_id, "forensics_deep_summary", p.name, json.dumps(res.get("findings"))[:1000])
                    ev_ids.append(ev["evidence_id"])
                for label, content in res.get("blobs") or []:
                    blobs.append((f"{p.name} [{label}]", f"forensics_deep:{label}", content))
            # Extended category analyzers (SQLite/WAL, .git, disk magic, OOXML, PDF FlateDecode, PNG/WAV, PCAPNG, cloud/IAM, BF/Ook!)
            if p.exists():
                try:
                    from intelligence.category_analyzers import (
                        analyze_forensics_or_stego_artifact,
                        analyze_misc_artifact,
                        analyze_pcap_deep,
                        audit_cloud_container_config,
                    )
                    ext_f = analyze_forensics_or_stego_artifact(p)
                    if ext_f.get("ok"):
                        used_tools.append("category_analyzers:forensics")
                        if ext_f.get("observations"):
                            ev = store.store_evidence(spec.challenge_id, "forensics_extended_summary", p.name, json.dumps(ext_f["observations"])[:1500])
                            ev_ids.append(ev["evidence_id"])
                        blobs.extend(ext_f.get("blobs") or [])
                    if p.is_file():
                        raw_head = p.read_bytes()[:4]
                        if raw_head in (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x0a\x0d\x0d\x0a") or p.suffix.lower() in (".pcap", ".pcapng"):
                            pr = analyze_pcap_deep(p.read_bytes(), p.name)
                            if pr.get("ok"):
                                used_tools.append("category_analyzers:pcap_deep")
                                blobs.extend(pr.get("blobs") or [])
                        else:
                            mr = analyze_misc_artifact(p)
                            if mr.get("ok"):
                                used_tools.append("category_analyzers:misc")
                                if mr.get("observations"):
                                    ev = store.store_evidence(spec.challenge_id, "misc_extended_summary", p.name, json.dumps(mr["observations"])[:1500])
                                    ev_ids.append(ev["evidence_id"])
                                blobs.extend(mr.get("blobs") or [])
                            elif p.stat().st_size <= 262144:
                                cfg_txt = p.read_text(encoding="utf-8", errors="ignore")
                                cfg_r = audit_cloud_container_config(cfg_txt, p.name)
                                if cfg_r.get("ok"):
                                    used_tools.append("category_analyzers:cloud_config")
                                    blobs.extend(cfg_r.get("blobs") or [])
                except Exception:
                    pass
        return blobs, used_tools, ev_ids, f"Pro Deep Forensics extracted magic/archive/PDF/SQLite/Git/PCAP data ({len(blobs)} outputs)."

    def _strat_re_pro_scripts(self, spec: CTFChallengeSpec, inspection: dict[str, Any], store: CTFMemoryStore):
        from .ctf_solvers_pro import deobfuscate_re_script
        blobs: list[tuple[str, str, str]] = []
        used_tools = ["ctf_re_pro_deobfuscator"]
        ev_ids: list[str] = []

        for ap in spec.artifact_paths:
            p = Path(ap)
            if not p.is_file():
                continue
            res = deobfuscate_re_script(p)
            if res.get("findings"):
                ev = store.store_evidence(spec.challenge_id, "re_pro_deobfuscate", p.name, json.dumps(res["findings"])[:1000])
                ev_ids.append(ev["evidence_id"])
            for label, content in res.get("blobs") or []:
                blobs.append((f"{p.name} [{label}]", f"re_pro:{label}", content))
            # Extended static RE analyzers (.wasm, .class, .apk/.dex, .pyc, ELF Capstone XOR, esolang BF/Ook!)
            try:
                from intelligence.category_analyzers import analyze_misc_artifact, analyze_re_artifact
                re_ext = analyze_re_artifact(p)
                if re_ext.get("ok"):
                    used_tools.append("category_analyzers:re")
                    if re_ext.get("observations"):
                        ev = store.store_evidence(spec.challenge_id, "re_extended_summary", p.name, json.dumps(re_ext["observations"])[:1500])
                        ev_ids.append(ev["evidence_id"])
                    blobs.extend(re_ext.get("blobs") or [])
                if p.suffix.lower() in (".bf", ".b", ".ook"):
                    mr = analyze_misc_artifact(p)
                    if mr.get("ok"):
                        used_tools.append("category_analyzers:misc")
                        blobs.extend(mr.get("blobs") or [])
            except Exception:
                pass
        return blobs, used_tools, ev_ids, f"Pro RE static deobfuscator inspected .pyc/JS/byte arrays ({len(blobs)} outputs)."

    def _strat_pwn_pro_triage(self, spec: CTFChallengeSpec, inspection: dict[str, Any], store: CTFMemoryStore):
        from .ctf_solvers_pro import analyze_elf_security
        blobs: list[tuple[str, str, str]] = []
        used_tools = ["ctf_pwn_elf_profiler"]
        ev_ids: list[str] = []

        for ap in spec.artifact_paths:
            p = Path(ap)
            if not p.is_file():
                continue
            info = analyze_elf_security(p)
            if info.get("is_elf"):
                summary = json.dumps(info, indent=2)
                ev = store.store_evidence(spec.challenge_id, "pwn_elf_triage", p.name, summary[:2000])
                ev_ids.append(ev["evidence_id"])
                blobs.append((f"{p.name} [ELF_triage]", "pwn_binary_triage_helper", summary))
            try:
                from intelligence.category_analyzers import analyze_crash_dump_and_cyclic, analyze_re_artifact
                if info.get("is_elf"):
                    re_ext = analyze_re_artifact(p)
                    if re_ext.get("ok"):
                        used_tools.append("category_analyzers:elf_capstone")
                        blobs.extend(re_ext.get("blobs") or [])
                elif p.stat().st_size <= 262144:
                    cd_res = analyze_crash_dump_and_cyclic(p.read_text(encoding="utf-8", errors="ignore"))
                    if cd_res.get("ok"):
                        used_tools.append("category_analyzers:crash_cyclic")
                        blobs.extend(cd_res.get("blobs") or [])
            except Exception:
                pass
        return blobs, used_tools, ev_ids, f"Pro Binary/Pwn static triage profiled ELF mitigations & symbols ({len(blobs)} outputs)."

    def _strat_osint_pro_metadata(self, spec: CTFChallengeSpec, inspection: dict[str, Any], store: CTFMemoryStore):
        from .ctf_solvers_pro import extract_osint_metadata
        blobs: list[tuple[str, str, str]] = []
        used_tools = ["ctf_osint_metadata_intel"]
        ev_ids: list[str] = []
        osint_items: list[tuple[str, bytes]] = []

        for ap in spec.artifact_paths:
            p = Path(ap)
            if not p.is_file():
                continue
            meta = extract_osint_metadata(p)
            if meta:
                summary = json.dumps(meta, indent=2)
                ev = store.store_evidence(spec.challenge_id, "osint_metadata", p.name, summary[:2000])
                ev_ids.append(ev["evidence_id"])
                blobs.append((f"{p.name} [OSINT_meta]", "osint_metadata_intel", summary))
            if p.stat().st_size <= 2_000_000:
                osint_items.append((p.name, p.read_bytes()))
        if osint_items:
            try:
                from intelligence.category_analyzers import convert_exif_gps_and_correlate
                gps_res = convert_exif_gps_and_correlate(osint_items)
                if gps_res.get("ok"):
                    used_tools.append("category_analyzers:osint_gps")
                    if gps_res.get("observations"):
                        ev = store.store_evidence(spec.challenge_id, "osint_gps_correlation", "category_analyzers", json.dumps(gps_res["observations"])[:1500])
                        ev_ids.append(ev["evidence_id"])
                    blobs.extend(gps_res.get("blobs") or [])
            except Exception:
                pass
        return blobs, used_tools, ev_ids, f"Pro OSINT metadata intel extracted EXIF/PDF/indicators ({len(blobs)} outputs)."

    def _finalize_report(
        self,
        spec: CTFChallengeSpec,
        store: CTFMemoryStore,
        *,
        classification: dict[str, Any],
        inspection: dict[str, Any],
        status: str,
        elapsed: float,
        budget_reason: str,
        prior_lessons: list[dict[str, Any]],
        avail_tools: list[str] | None = None,
        counters: dict[str, int] | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        tasks = store.list_tasks(spec.challenge_id)
        hyps = store.list_hypotheses(spec.challenge_id)
        execs = store.list_tool_executions(spec.challenge_id)
        cands = store.list_flag_candidates(spec.challenge_id)
        kg = store.kg_export(spec.challenge_id)

        genuinely_executed_specialists = sorted({
            f"{t['specialist_id']} ({t['specialist_name']})"
            for t in tasks
            if t.get("genuinely_executed")
        })
        from .flag_engine import build_challenge_evidence_record
        _top_valid = [c for c in cands if c["validation_status"] == "VALID"]
        _top_cand = _top_valid[0] if _top_valid else (cands[0] if cands else None)
        _cat_name = str((classification or {}).get("category") or (classification or {}).get("primary_category") or spec.category_hint or "miscellaneous")
        _ev_record = build_challenge_evidence_record(
            challenge_id=spec.challenge_id,
            category=_cat_name,
            challenge_files=list(spec.artifact_paths or []),
            analysis_steps=[str(h.get("hypothesis") or h.get("title") or "") for h in hyps[:20]],
            tool_invocations=[{"tool": e.get("tool_name", ""), "status": e.get("status", "")} for e in execs[:30]],
            observations=[str(t.get("summary") or "") for t in tasks[:20] if t.get("summary")],
            candidate_flag=_top_cand,
            validation_result=_top_cand,
        )
        from .models import CTF_CATEGORY_SUPPORT_TIERS as _CTF_TIERS
        _support_tier = _CTF_TIERS.get(_cat_name, "unknown") if _cat_name else "unknown"
        _enriched_class = dict(classification or {})
        if _cat_name:
            _enriched_class["category_support_tier"] = _support_tier
        _eff_note = str(note or "")
        if _support_tier in ("static_triage_only", "unsupported_deferred"):
            _tier_msg = (
                f"Category '{_cat_name}' support_tier='{_support_tier}': "
                + (
                    "automated active exploit synthesis is intentionally disabled; static artifact inspection/triage only."
                    if _support_tier == "static_triage_only"
                    else "dedicated automated solver strategies are deferred; generic artifact/clue inspection executed only."
                )
            )
            _eff_note = f"{_eff_note} {_tier_msg}".strip()

        # Build concise working_methods list capturing exact strategy/method/repro for writeup export
        working_methods: list[dict[str, Any]] = []
        for c in (_top_valid or [c for c in cands if c["validation_status"] == "CANDIDATE"])[:5]:
            src = str(c.get("source_location") or c.get("source") or "ctf_solver")
            meth = str(c.get("discovery_method") or c.get("extraction_method") or src)
            art_arg = " ".join(f"--artifact {a}" for a in spec.artifact_paths[:2])
            url_arg = f"--url {spec.target_url}" if spec.target_url else ""
            repro = f'strix-ctf solve --title "{spec.title}" {art_arg} {url_arg} --category-hint {_cat_name}'.strip()
            working_methods.append({
                "strategy": src,
                "method": meth,
                "repro_command": repro,
                "output_excerpt": str(c.get("value") or c.get("flag_value") or c.get("candidate_value") or ""),
            })

        from .models import CATEGORY_TO_SPECIALIST as _CAT_TO_SPEC
        _primary_spec = str((classification or {}).get("primary_specialist_id") or _CAT_TO_SPEC.get(_cat_name, "CTF-00"))
        return {
            "challenge_id": spec.challenge_id,
            "project_id": spec.project_id,
            "title": spec.title,
            "category": _cat_name,
            "primary_specialist_id": _primary_spec,
            "artifact_paths": list(spec.artifact_paths or []),
            "status": status,
            "stage": "COMPLETED" if str(status).lower() in ("solved_validated", "candidate_found") else status,
            "elapsed_sec": elapsed,
            "budget_stop_reason": budget_reason,
            "classification": _enriched_class,
            "category_support_tier": _support_tier,
            "artifacts_summary": {
                "valid_count": len(inspection.get("artifacts") or []),
                "invalid_or_missing": inspection.get("missing_or_invalid") or [],
                "indicators": inspection.get("indicators") or [],
            },
            "prior_knowledge_retrieved_count": len(prior_lessons),
            "tools_available_for_category": avail_tools or [],
            "tools_executed_count": len(execs),
            "tools_executed_names": sorted({e["tool_name"] for e in execs}),
            "specialists_genuinely_executed": genuinely_executed_specialists,
            "strategies_executed": [{"strategy": h.get("strategy") or h.get("title"), "status": h.get("status"), "summary": h.get("rationale", "")} for h in hyps],
            "working_methods": working_methods,
            "valid_flags": [
                {
                    "value": c.get("value") or c.get("flag_value") or "",
                    "source": c.get("source_location") or c.get("discovery_method") or "",
                    "method": c.get("discovery_method") or "",
                    "state": "VALID",
                }
                for c in _top_valid
            ],
            "candidate_flags": [
                {
                    "value": c.get("value") or c.get("flag_value") or "",
                    "source": c.get("source_location") or c.get("discovery_method") or "",
                    "method": c.get("discovery_method") or "",
                    "state": c.get("validation_status", "CANDIDATE"),
                }
                for c in cands
                if c["validation_status"] == "CANDIDATE"
            ],
            "hypotheses": {
                "total": len(hyps),
                "succeeded": [h for h in hyps if h["status"] == "succeeded"],
                "failed": [h for h in hyps if h["status"] == "failed"],
            },
            "flags": {
                "valid": _top_valid,
                "candidates_evidence_supported": [c for c in cands if c["validation_status"] == "CANDIDATE"],
                "invalid_rejected": [c for c in cands if c["validation_status"] == "INVALID"],
                "inconclusive": [c for c in cands if c["validation_status"] == "INCONCLUSIVE"],
                "all_records": cands,
            },
            "evidence_record": _ev_record,
            "ctf_knowledge_graph": {"node_count": kg["node_count"], "edge_count": kg["edge_count"]},
            "counters": counters or {},
            "note": _eff_note,
        }


def get_ctf_dashboard_snapshot(*, base_root: Path | None = None) -> dict[str, Any]:
    """Aggregate read-only telemetry strictly from `$STRIX_HOME/ctf_projects/` for the dashboard."""
    from .models import is_ctf_mode_enabled

    root = base_root or CTF_PROJECTS_ROOT
    ts = CTFToolSelector()
    tool_inv = ts.discover_tools()
    ke = CTFKnowledgeEngine(base_root=root)
    lessons = ke.list_all_lessons(limit=30)

    challenges: list[dict[str, Any]] = []
    all_tasks: list[dict[str, Any]] = []
    all_execs: list[dict[str, Any]] = []
    all_flags: list[dict[str, Any]] = []
    all_hyps: list[dict[str, Any]] = []
    projects: list[str] = []

    if root.is_dir():
        for p in sorted(root.iterdir()):
            if p.is_dir() and (p / "ctf_state.db").is_file():
                projects.append(p.name)
                st = CTFMemoryStore(p.name, base_root=root)
                challenges.extend(st.list_challenges(limit=50))
                all_tasks.extend(st.list_tasks())
                all_execs.extend(st.list_tool_executions())
                all_flags.extend(st.list_flag_candidates())
                all_hyps.extend(st.list_hypotheses())

    challenges.sort(key=lambda x: str(x.get("started_at") or ""), reverse=True)
    session_tokens_total = 0
    session_specialists: set[str] = set()
    if base_root is None and (os.environ.get("STRIX_TEST_MODE") != "1" or os.environ.get("STRIX_CTF_DESKTOP_DIR")):
        try:
            from .session_documentation import CTFSessionDocumentationManager

            mgr = CTFSessionDocumentationManager()
            for s_meta in mgr.list_sessions():
                sn = str(s_meta.get("session_name") or "").strip()
                if not sn:
                    continue
                try:
                    m = mgr.get_session(sn)
                except Exception:
                    continue
                sess_key = f"SESSION:{sn}"
                if sess_key not in projects:
                    projects.append(sess_key)
                session_tokens_total += int(m.get("session_tokens_used") or 0)
                for ch in m.get("challenges") or []:
                    if not isinstance(ch, dict):
                        continue
                    v_st = str(ch.get("verification_status") or "UNSOLVED").upper()
                    mapped_st = (
                        "solved_validated"
                        if v_st in ("SOLVED_VERIFIED", "FLAG_FOUND_UNSUBMITTED")
                        else ("candidate_found_unvalidated" if v_st in ("FLAG_UNVERIFIED", "PARTIALLY_SOLVED") else "unsolved")
                    )
                    cid = str(ch.get("challenge_id") or "")
                    contrib = str(ch.get("contributor_id") or "").strip()
                    if contrib and contrib != "RecordedNativeAgent":
                        session_specialists.add(contrib)
                    rep_rel = str(ch.get("report_file") or "")
                    rep_base = str(ch.get("report_basename") or (Path(rep_rel).name if rep_rel else ""))
                    challenges.append({
                        "challenge_id": cid,
                        "title": str(ch.get("title") or cid),
                        "category": str(ch.get("category_folder") or ch.get("category") or "ctf"),
                        "stage": v_st,
                        "status": mapped_st,
                        "session_name": sn,
                        "contributor_id": contrib or "—",
                        "report_basename": rep_base,
                        "report_file": rep_rel,
                        "started_at": str(ch.get("recorded_at_utc") or ""),
                    })
                    has_flag = bool(ch.get("flag_sha256")) or (
                        bool(ch.get("flag_display")) and str(ch.get("flag_display")).upper() != "NOT_FOUND"
                    )
                    if has_flag:
                        all_flags.append({
                            "candidate_id": f"{sn}:{cid}",
                            "challenge_id": cid,
                            "session_name": sn,
                            "contributor_id": contrib or "—",
                            "discovery_method": contrib or "native_agent",
                            "format_matched": True,
                            "validation_status": "VALID" if v_st in ("SOLVED_VERIFIED", "FLAG_FOUND_UNSUBMITTED") else "CANDIDATE",
                            "confidence": 1.0 if v_st == "SOLVED_VERIFIED" else 0.75,
                            "report_basename": rep_base,
                            "report_file": rep_rel,
                        })
        except Exception:
            pass

    genuinely_exec_specs = sorted({
        f"{t['specialist_id']} ({t['specialist_name']})"
        for t in all_tasks
        if t.get("genuinely_executed")
    } | session_specialists)
    return {
        "ctf_mode_enabled": is_ctf_mode_enabled(),
        "isolated_storage_root": str(root),
        "vapt_isolation_guaranteed": True,
        "projects": projects,
        "summary": {
            "total_challenges": len(challenges),
            "active_challenges": sum(1 for c in challenges if c.get("status") == "active"),
            "solved_validated": sum(1 for c in challenges if c.get("status") == "solved_validated"),
            "candidate_found": sum(1 for c in challenges if c.get("status") == "candidate_found_unvalidated"),
            "valid_flags": sum(1 for f in all_flags if f.get("validation_status") == "VALID"),
            "candidate_flags": sum(1 for f in all_flags if f.get("validation_status") == "CANDIDATE"),
            "invalid_rejected_flags": sum(1 for f in all_flags if f.get("validation_status") == "INVALID"),
            "failed_hypotheses": sum(1 for h in all_hyps if h.get("status") == "failed"),
            "tools_executed_total": len(all_execs),
            "specialists_genuinely_executed": genuinely_exec_specs,
            "total_elapsed_sec": round(sum(float(c.get("elapsed_sec") or 0.0) for c in challenges), 2),
            "total_tokens": sum(int(c.get("token_usage") or 0) for c in challenges) + session_tokens_total,
            "shared_lessons_count": len(lessons),
        },
        "challenges": challenges[:300],
        "recent_flags": all_flags[:300],
        "failed_hypotheses": [h for h in all_hyps if h.get("status") == "failed"][:25],
        "recent_tool_executions": all_execs[:30],
        "tool_inventory": tool_inv["summary"],
        "shared_lessons": lessons[:15],
    }
