#!/usr/bin/env python3
"""
strix-enterprise — Interactive & Scriptable Enterprise VAPT Master Orchestrator CLI.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

from .executor import EXECUTION_SEQUENCE, EnterpriseOrchestrator
from .phases import PHASE_MAP
from .report_generator import generate_all_reports
from .safety import ScopeManifest, clear_emergency_stop, normalize_host, trigger_emergency_stop
from .state import PROJECTS_ROOT, AssessmentStateStore, list_all_projects, new_id
from .workbook_builder import build_master_workbook


def _resolve_store(project_id: str) -> AssessmentStateStore:
    pdir = PROJECTS_ROOT / project_id
    if not pdir.is_dir():
        raise SystemExit(f"[strix-enterprise] Project not found: {project_id} (checked {pdir})")
    return AssessmentStateStore(pdir)


def _create_project(
    target: str,
    auth_ref: str,
    authorized_by: str,
    subdomains: list[str],
    ips: list[str],
    exclusions: list[str],
    env: str,
    rate: int,
    concurrency: int,
    window: str,
    workflow: str = "full_enterprise_vapt",
) -> tuple[str, AssessmentStateStore]:
    host, root_dom, seed_url = normalize_host(target)
    try:
        from strix_paths import load_optional_module; _bb = load_optional_module('bugbounty.program_profile'); find_matching_engagement = getattr(_bb, 'find_matching_engagement', lambda _t: {'status': 'none', 'program': None})
        matched_eng = find_matching_engagement(target)
        if isinstance(matched_eng, dict) and matched_eng.get("excluded"):
            raise PermissionError(f"Target '{target}' is explicitly EXCLUDED by persistent engagement policy ({matched_eng.get('program')})")
    except PermissionError:
        raise
    except Exception:
        pass
    pid = new_id("PRJ")
    tid = new_id("TGT")
    eff_primary = root_dom if subdomains else host
    subs = sorted({s.strip().lower() for s in subdomains if s.strip()} | ({host} if host != eff_primary else set()))
    manifest = ScopeManifest(
        project_id=pid,
        target_id=tid,
        primary_domain=eff_primary,
        seed_url=seed_url,
        authorized_subdomains=subs,
        approved_ip_ranges=[x.strip() for x in ips if x.strip()],
        excluded_assets=[x.strip() for x in exclusions if x.strip()],
        environment=env,
        authorization_reference=auth_ref,
        authorized_by=authorized_by,
        authorization_confirmed=bool(auth_ref.strip()),
        max_requests_per_sec=max(1, min(20, rate)),
        max_concurrency=max(1, min(5, concurrency)),
        testing_window_utc=window,
    )
    store = AssessmentStateStore(PROJECTS_ROOT / pid)
    store.save_project(manifest, workflow_name=workflow, status="initialized")
    if manifest.authorization_confirmed:
        store.record_approval(pid, "P01", "Written Authorization & Scope Manifest", "APPROVED", authorized_by or "Operator", auth_ref)
    return pid, store


def _interactive_wizard() -> int:
    print("=" * 78)
    print("  STRIX ENTERPRISE AUTONOMOUS VAPT COMMAND CENTER (12-Phase | 35-Sheet XLSX)")
    print("=" * 78)
    print("  1) New Enterprise Assessment")
    print("  2) Resume Existing Assessment")
    print("  3) View Assessment History & Status")
    print("  4) Approve Pending Phase Checkpoint")
    print("  5) Emergency Stop Active Assessment")
    print("  6) Exit")
    choice = input("\nSelect option [1-6]: ").strip()

    if choice == "1":
        target = input("TARGET (authorized domain or URL, e.g. example.com): ").strip()
        if not target:
            print("Target is required.")
            return 2
        from strix_paths import load_optional_module; _bb = load_optional_module('bugbounty.program_profile'); find_matching_engagement = getattr(_bb, 'find_matching_engagement', lambda _t: {'status': 'none', 'program': None})
        eng_match = find_matching_engagement(target)
        m_status = eng_match.get("status")
        m_prog = eng_match.get("program")
        if m_status in ("excluded", "unlisted_subdomain") and m_prog is not None:
            print(f"[BLOCKED] Target '{target}' is out of scope for engagement '{m_prog.program_name}' ({(eng_match.get('decision') or {}).get('reason')}).")
            return 2
        if m_status == "authorized" and m_prog is not None:
            auth_ref = str(getattr(m_prog, "authorization_reference", "") or f"PROGRAM:{m_prog.slug}")
            auth_by = str(getattr(m_prog, "authorized_by", "") or m_prog.program_name)
            env = str(getattr(m_prog, "environment", "") or "bug-bounty-program")
            subs_list = list(m_prog.authorized_domains or [])
            excl_list = list(m_prog.excluded_assets or [])
            rate_int = int((m_prog.rate_limits or {}).get("max_requests_per_second", 5))
            win_raw = "00:00-23:59"
            ips_list: list[str] = []
            mode_raw = "strix"
            print(f"[AUTHORIZED] Reusing persistent engagement '{m_prog.program_name}' (ref={auth_ref}, owner={auth_by}).")
        elif os.environ.get("STRIX_AUTH_REF", "").strip():
            auth_ref = os.environ["STRIX_AUTH_REF"].strip()
            auth_by = os.environ.get("STRIX_AUTH_BY", "Authorized Operator").strip()
            env = os.environ.get("STRIX_ENV", "staging").strip()
            subs_list = []
            excl_list = [s.strip() for s in os.environ.get("STRIX_EXCLUDED_ASSETS", "").split(",") if s.strip()]
            rate_int = 5
            win_raw = "00:00-23:59"
            ips_list = []
            mode_raw = "strix"
            print(f"[AUTHORIZED] Using explicit STRIX_AUTH_REF={auth_ref}.")
        else:
            print("[BLOCKED] Target is not registered in any persistent engagement configuration.")
            print("Register it once via: strix-bounty program create --name '<Engagement>' --slug '<slug>' --url '<url>' --auth-ref '<ref>' --domain '<host>'")
            return 2

        pid, store = _create_project(
            target=target,
            auth_ref=auth_ref,
            authorized_by=auth_by,
            subdomains=subs_list,
            ips=ips_list,
            exclusions=excl_list,
            env=env,
            rate=rate_int,
            concurrency=3,
            window=win_raw,
        )
        print(f"\n[CREATED] Project {pid} -> {store.project_dir}")
        orch = EnterpriseOrchestrator(store)
        print("[RUNNING] Executing Phases P01 -> P05 + P07 (Adaptive Strategy)...")
        res = orch.run_all(strix_mode=mode_raw, auto_approve_p06=False, resume=True)
        print(json.dumps(res, indent=2))
        if res.get("P06", {}).get("status") == "blocked_approval":
            print("\n" + "-" * 78)
            print("HUMAN APPROVAL CHECKPOINT — PHASE 06 (Controlled OWASP Verification)")
            print(f"Review generated instruction: {store.project_dir}/workspace_inject/p06_strix_instruction.txt")
            ap = input("Approve Phase 06 active verification and continue through Phase 12? [yes/NO]: ").strip().lower()
            if ap == "yes":
                store.record_approval(pid, "P06", f"Controlled Phase 06 ({mode_raw})", "APPROVED", auth_by, "Interactive operator approval")
                res2 = orch.run_all(strix_mode=mode_raw, auto_approve_p06=True, resume=True)
                print(json.dumps(res2, indent=2))
            else:
                print(f"[PAUSED] Checkpoint saved. Resume anytime with: strix-enterprise approve {pid} --phase P06 --by '{auth_by}' && strix-enterprise resume {pid}")
        return 0

    if choice == "2":
        projs = list_all_projects()
        if not projs:
            print("No existing projects found.")
            return 0
        shown_projs = projs[:10]
        for i, p in enumerate(shown_projs, 1):
            print(f"  {i}) {p['project_id']} | {p['primary_domain']} | status={p['status']} | done={len(p['completed_phases'])}/12")
        pid = input("Enter Project ID (or 1-10) to resume: ").strip()
        if pid.isdigit() and 1 <= int(pid) <= len(shown_projs):
            pid = shown_projs[int(pid) - 1]["project_id"]
        mode_raw = input("Phase 06 Mode [strix / safe-audit] (default strix): ").strip().lower() or "strix"
        orch = EnterpriseOrchestrator(_resolve_store(pid))
        print(json.dumps(orch.run_all(strix_mode=mode_raw, resume=True), indent=2))
        return 0

    if choice == "3":
        for p in list_all_projects():
            print(f"- {p['project_id']} | {p['primary_domain']} | status={p['status']} | phases={len(p['completed_phases'])}/12 | updated={p['updated_at']}")
        return 0

    if choice == "4":
        pid = input("Project ID: ").strip()
        phase = input("Phase ID (e.g. P06): ").strip().upper()
        who = input("Approved By: ").strip() or "Operator"
        note = input("Justification: ").strip() or "Approved"
        st = _resolve_store(pid)
        aid = st.record_approval(pid, phase, f"Phase {phase} Approval", "APPROVED", who, note)
        print(f"Recorded approval {aid} for {pid} ({phase}).")
        return 0

    if choice == "5":
        pid = input("Project ID to EMERGENCY STOP: ").strip()
        reason = input("Reason: ").strip() or "Operator emergency stop"
        st = _resolve_store(pid)
        flag = trigger_emergency_stop(st.project_dir, reason)
        st.update_project_status("emergency_stopped")
        print(f"[EMERGENCY STOP ACTIVE] Created {flag}")
        return 0

    return 0


def main() -> int:
    if len(sys.argv) == 1:
        return _interactive_wizard()

    ap = argparse.ArgumentParser(prog="strix-enterprise", description="Strix Enterprise 12-Phase Autonomous VAPT Master Workflow")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_new = sub.add_parser("new", help="Create a new authorized assessment project")
    p_new.add_argument("--target", "-t", required=True)
    p_new.add_argument("--auth-ref", required=True, help="Explicit written authorization reference")
    p_new.add_argument("--authorized-by", default="Security Lead")
    p_new.add_argument("--subdomains", default="", help="Comma-separated authorized subdomains")
    p_new.add_argument("--ips", default="", help="Comma-separated approved IP/CIDR ranges")
    p_new.add_argument("--exclude", default="", help="Comma-separated excluded assets")
    p_new.add_argument("--env", default="staging")
    p_new.add_argument("--rate", type=int, default=5)
    p_new.add_argument("--concurrency", type=int, default=3)
    p_new.add_argument("--window", default="00:00-23:59")

    p_run = sub.add_parser("run", help="Run assessment phases (resumable)")
    p_run.add_argument("project_id")
    p_run.add_argument("--mode", choices=("strix", "safe-audit"), default="strix")
    p_run.add_argument("--phase", default="", help="Run a single phase ID (e.g. P02)")
    p_run.add_argument("--approve-p06", action="store_true", help="Record explicit operator approval for P06")
    p_run.add_argument("--import-strix-run", default="", help="Optional existing strix_runs/<dir> to ingest")
    p_run.add_argument("--force", action="store_true", help="Re-run even already completed phases")

    p_res = sub.add_parser("resume", help="Resume an interrupted or paused assessment")
    p_res.add_argument("project_id")
    p_res.add_argument("--mode", choices=("strix", "safe-audit"), default="strix")
    p_res.add_argument("--approve-p06", action="store_true")
    p_res.add_argument("--import-strix-run", default="")

    p_app = sub.add_parser("approve", help="Record explicit human approval for a phase checkpoint")
    p_app.add_argument("project_id")
    p_app.add_argument("--phase", required=True)
    p_app.add_argument("--by", required=True)
    p_app.add_argument("--note", default="Operator approved")

    p_stop = sub.add_parser("stop", help="Trigger emergency stop on a project")
    p_stop.add_argument("project_id")
    p_stop.add_argument("--reason", default="Operator emergency stop")

    p_cstop = sub.add_parser("clear-stop", help="Clear emergency stop flag to allow resume")
    p_cstop.add_argument("project_id")

    p_stat = sub.add_parser("status", help="Show detailed phase, approval, and finding status")
    p_stat.add_argument("project_id")

    p_wb = sub.add_parser("workbook", help="Rebuild the 35-sheet STRIX_ENTERPRISE_VAPT_MASTER.xlsx")
    p_wb.add_argument("project_id")

    p_rep = sub.add_parser("report", help="Rebuild all 12 multi-format reports (MD/HTML/PDF/CSV/JSON)")
    p_rep.add_argument("project_id")

    sub.add_parser("history", help="List all enterprise assessment projects")

    args = ap.parse_args()

    if args.cmd == "new":
        pid, store = _create_project(
            target=args.target,
            auth_ref=args.auth_ref,
            authorized_by=args.authorized_by,
            subdomains=[s for s in args.subdomains.split(",") if s.strip()],
            ips=[s for s in args.ips.split(",") if s.strip()],
            exclusions=[s for s in args.exclude.split(",") if s.strip()],
            env=args.env,
            rate=args.rate,
            concurrency=args.concurrency,
            window=args.window,
        )
        print(json.dumps({"project_id": pid, "project_dir": str(store.project_dir), "status": "initialized"}, indent=2))
        return 0

    if args.cmd == "run":
        orch = EnterpriseOrchestrator(_resolve_store(args.project_id))
        res = orch.run_all(
            strix_mode=args.mode,
            auto_approve_p06=args.approve_p06,
            import_strix_run=args.import_strix_run,
            resume=(not args.force),
            single_phase=args.phase,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "resume":
        orch = EnterpriseOrchestrator(_resolve_store(args.project_id))
        res = orch.run_all(
            strix_mode=args.mode,
            auto_approve_p06=args.approve_p06,
            import_strix_run=args.import_strix_run,
            resume=True,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "approve":
        st = _resolve_store(args.project_id)
        aid = st.record_approval(args.project_id, args.phase.upper(), f"Phase {args.phase.upper()} Checkpoint", "APPROVED", args.by, args.note)
        print(json.dumps({"approval_id": aid, "project_id": args.project_id, "phase": args.phase.upper(), "decision": "APPROVED"}, indent=2))
        return 0

    if args.cmd == "stop":
        st = _resolve_store(args.project_id)
        flag = trigger_emergency_stop(st.project_dir, args.reason)
        st.update_project_status("emergency_stopped")
        print(json.dumps({"status": "emergency_stopped", "flag": str(flag)}, indent=2))
        return 0

    if args.cmd == "clear-stop":
        st = _resolve_store(args.project_id)
        clear_emergency_stop(st.project_dir)
        st.update_project_status("resumable")
        print(json.dumps({"status": "cleared"}, indent=2))
        return 0

    if args.cmd == "status":
        st = _resolve_store(args.project_id)
        proj = st.load_project()
        done = sorted(st.completed_phase_ids())
        p08 = st.load_dataset("p08_validated_findings", {})
        p09 = st.load_dataset("p09_risk_analysis", {})
        print(json.dumps({
            "project_id": args.project_id,
            "domain": proj["primary_domain"],
            "status": proj["status"],
            "completed_phases": done,
            "remaining_phases": [p for p in EXECUTION_SEQUENCE if p not in done],
            "posture_grade": p09.get("posture_grade", "N/A"),
            "posture_score": p09.get("posture_score", 100),
            "confirmed": len(p08.get("confirmed") or []),
            "likely": len(p08.get("likely") or []),
            "false_positives": len(p08.get("false_positives") or []),
            "approvals": st.get_approvals(),
            "project_dir": str(st.project_dir),
        }, indent=2))
        return 0

    if args.cmd == "workbook":
        st = _resolve_store(args.project_id)
        p = build_master_workbook(st)
        print(json.dumps({"workbook": str(p), "size_bytes": p.stat().st_size}, indent=2))
        return 0

    if args.cmd == "report":
        st = _resolve_store(args.project_id)
        print(json.dumps(generate_all_reports(st), indent=2))
        return 0

    if args.cmd == "history":
        print(json.dumps(list_all_projects(), indent=2, default=str))
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
