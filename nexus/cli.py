#!/usr/bin/env python3
"""
strix-nexus (and strix-apex) — STRIX NEXUS Autonomous Security Intelligence CLI.
"""

from __future__ import annotations

import argparse
import json
import sys

from enterprise.cli import _create_project, _resolve_store
from enterprise.safety import clear_emergency_stop, trigger_emergency_stop
from enterprise.state import list_all_projects

from .agents import StrixNexusCore
from .dashboard import render_nexus_dashboard
from .knowledge_graph import KnowledgeGraph
from .tool_registry import inspect_registry


def main() -> int:
    ap = argparse.ArgumentParser(
        prog="strix-nexus",
        description="STRIX APEX & STRIX NEXUS — Autonomous Enterprise Security Intelligence & Adversarial Reasoning Engine",
    )
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_new = sub.add_parser("new", help="Register authorized target & create isolated Nexus engagement")
    p_new.add_argument("--target", "-t", required=True)
    p_new.add_argument("--auth-ref", required=True)
    p_new.add_argument("--authorized-by", default="Security Lead")
    p_new.add_argument("--subdomains", default="")
    p_new.add_argument("--ips", default="")
    p_new.add_argument("--exclude", default="")
    p_new.add_argument("--env", default="staging")
    p_new.add_argument("--rate", type=int, default=5)
    p_new.add_argument("--window", default="00:00-23:59")

    p_run = sub.add_parser("run", help="Execute STRIX NEXUS in MODE A (Discovery), B (Validation), or C (Approved Strix Deep)")
    p_run.add_argument("project_id")
    p_run.add_argument("--mode", "-m", choices=("A", "B", "C", "a", "b", "c"), default="B")
    p_run.add_argument("--approve", action="store_true", help="Record explicit human approval for validation phase")
    p_run.add_argument("--import-strix-run", default="")
    p_run.add_argument("--force", action="store_true")

    p_res = sub.add_parser("resume", help="Resume an interrupted or approval-paused Nexus engagement")
    p_res.add_argument("project_id")
    p_res.add_argument("--mode", "-m", choices=("A", "B", "C", "a", "b", "c"), default="B")
    p_res.add_argument("--approve", action="store_true")
    p_res.add_argument("--import-strix-run", default="")

    p_app = sub.add_parser("approve", help="Approve a human checkpoint (e.g. P06)")
    p_app.add_argument("project_id")
    p_app.add_argument("--phase", default="P06")
    p_app.add_argument("--by", required=True)
    p_app.add_argument("--note", default="Operator approved")

    p_stop = sub.add_parser("stop", help="Trigger immediate emergency stop")
    p_stop.add_argument("project_id")
    p_stop.add_argument("--reason", default="Operator emergency stop")

    p_cs = sub.add_parser("clear-stop", help="Clear emergency stop to resume")
    p_cs.add_argument("project_id")

    p_su = sub.add_parser("scope-update", help="Apply an authenticated mid-run scope update without restarting the assessment")
    p_su.add_argument("project_id")
    p_su.add_argument("--run-id", default="", help="Target run_id (defaults to active run)")
    p_su.add_argument("--by", default="", help="Authenticated operator identity")
    p_su.add_argument("--reason", required=True, help="Explicit audit justification for the scope change")
    p_su.add_argument("--add-subdomain", action="append", default=[], help="Explicit hostname to add to authorized_subdomains")
    p_su.add_argument("--remove-subdomain", action="append", default=[], help="Hostname to remove from authorized_subdomains")
    p_su.add_argument("--add-excluded", action="append", default=[], help="Hostname/URL to add to excluded_assets")
    p_su.add_argument("--enable-passive", action="store_true", help="Enable passive asset/subdomain discovery")
    p_su.add_argument("--disable-passive", action="store_true", help="Disable passive asset/subdomain discovery")
    p_su.add_argument("--allow-third-party", action="store_true", help="Explicitly allow an off-root host addition")

    for name in ("graph", "hypotheses", "chains", "decisions", "dashboard", "status"):
        p_s = sub.add_parser(name, help=f"Inspect or render {name} for a project")
        p_s.add_argument("project_id")

    sub.add_parser("tools", help="Display verified Tool Knowledge Registry")
    sub.add_parser("history", help="List all isolated engagements")

    args = ap.parse_args()

    if args.cmd == "new":
        pid, store = _create_project(
            target=args.target, auth_ref=args.auth_ref, authorized_by=args.authorized_by,
            subdomains=[s for s in args.subdomains.split(",") if s.strip()],
            ips=[s for s in args.ips.split(",") if s.strip()],
            exclusions=[s for s in args.exclude.split(",") if s.strip()],
            env=args.env, rate=args.rate, concurrency=3, window=args.window,
            workflow="strix_nexus_apex",
        )
        print(json.dumps({"project_id": pid, "project_dir": str(store.project_dir), "status": "initialized"}, indent=2))
        return 0

    if args.cmd in ("run", "resume"):
        store = _resolve_store(args.project_id)
        core = StrixNexusCore(store)
        res = core.execute(
            mode=args.mode.upper(),
            approve_validation=args.approve,
            import_strix_run=args.import_strix_run,
            resume=(True if args.cmd == "resume" else not getattr(args, "force", False)),
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.cmd == "approve":
        store = _resolve_store(args.project_id)
        aid = store.record_approval(args.project_id, args.phase.upper(), f"Nexus {args.phase.upper()} Checkpoint", "APPROVED", args.by, args.note)
        print(json.dumps({"approval_id": aid, "project_id": args.project_id, "phase": args.phase.upper(), "decision": "APPROVED"}, indent=2))
        return 0

    if args.cmd == "stop":
        store = _resolve_store(args.project_id)
        flag = trigger_emergency_stop(store.project_dir, args.reason)
        store.update_project_status("emergency_stopped")
        print(json.dumps({"status": "emergency_stopped", "flag": str(flag)}, indent=2))
        return 0

    if args.cmd == "clear-stop":
        store = _resolve_store(args.project_id)
        clear_emergency_stop(store.project_dir)
        store.update_project_status("resumable")
        print(json.dumps({"status": "cleared"}, indent=2))
        return 0

    if args.cmd == "scope-update":
        import getpass
        from enterprise.safety import apply_authenticated_scope_update
        store = _resolve_store(args.project_id)
        rid = str(args.run_id or (store.get_active_run_id() if hasattr(store, "get_active_run_id") else "") or "").strip()
        if not rid:
            print(json.dumps({"ok": False, "status": "no_active_run_id", "project_id": args.project_id}, indent=2))
            return 2
        passive_toggle = True if args.enable_passive else (False if args.disable_passive else None)
        res = apply_authenticated_scope_update(
            store.project_dir,
            rid,
            actor=args.by or f"Operator ({getpass.getuser()})",
            reason=args.reason,
            add_subdomains=list(args.add_subdomain or []),
            remove_subdomains=list(args.remove_subdomain or []),
            add_excluded_assets=list(args.add_excluded or []),
            set_passive_discovery_allowed=passive_toggle,
            authenticated_host_channel=True,
            source_channel="authenticated_cli",
            allow_third_party_explicit=bool(args.allow_third_party),
        )
        print(json.dumps(res, indent=2))
        return 0 if res.get("ok") else 2

    if args.cmd == "tools":
        print(json.dumps(inspect_registry(), indent=2))
        return 0

    if args.cmd == "history":
        print(json.dumps(list_all_projects(), indent=2, default=str))
        return 0

    store = _resolve_store(args.project_id)
    kg = KnowledgeGraph(store.db_path)
    if args.cmd == "graph":
        print(json.dumps(kg.export_graph(), indent=2))
    elif args.cmd == "hypotheses":
        print(json.dumps(kg.get_hypotheses(), indent=2))
    elif args.cmd == "chains":
        print(json.dumps(kg.get_attack_paths(), indent=2))
    elif args.cmd == "decisions":
        print(json.dumps(kg.get_decisions(), indent=2))
    elif args.cmd == "dashboard":
        p = render_nexus_dashboard(store, kg)
        print(json.dumps({"dashboard": str(p), "size_bytes": p.stat().st_size}, indent=2))
    elif args.cmd == "status":
        proj = store.load_project()
        g = kg.export_graph()
        print(json.dumps({
            "project_id": args.project_id, "domain": proj["primary_domain"], "status": proj["status"],
            "completed_phases": sorted(store.completed_phase_ids()),
            "graph_nodes": g["node_count"], "graph_edges": g["edge_count"],
            "hypotheses": len(kg.get_hypotheses()), "attack_paths": len(kg.get_attack_paths()),
            "decisions_logged": len(kg.get_decisions()),
        }, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
