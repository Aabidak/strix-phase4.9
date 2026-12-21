#!/usr/bin/env python3
"""
STRIX Phase 4.9.2 — Complete Portable CTF Edition Main Application (`strix_app.py`).

Provides the unified interactive STRIX terminal & CLI application integrating:
  - Interactive STRIX Shell (`strix> `) with natural `"Start CTF challenge"` trigger
  - Guided 10-Step CTF Workspace (`CTFWorkspaceEngine`) with 6-state TODO lifecycle:
      PENDING | RUNNING | COMPLETED | BLOCKED | FAILED | VERIFIED
  - Persistent Sessions & Checkpoints (`sessions`, `resume <ws_id>`)
  - Dual Operating Profiles (`OFFLINE MODE` & `AI-ASSISTED MODE`) with error recovery
  - Model Selection & Router Integration (`:9092`)
  - Unified Knowledge Base (`strix_kb.db` — 9,425 docs), Tool Registry & MCP Interfaces
  - Live Dashboard (`:9095`) & Functional Visual Brain (`:9096/brain`) integration
  - Reproducible Writeup Reporting, Settings, and Live Resource Monitoring
"""
from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Any

STRIX_HOME = Path(os.environ.get("STRIX_HOME") or Path(__file__).resolve().parent)
if str(STRIX_HOME) not in sys.path:
    sys.path.insert(0, str(STRIX_HOME))

from ctf import (
    CTF_CATEGORIES,
    CTF_SPECIALISTS,
    CTFWorkspaceEngine,
    collect_resource_snapshot,
    detect_operating_mode,
    generate_practice_pack,
    load_strix_settings,
    query_router_status,
    save_strix_settings,
)

VERSION = "4.9.2-ctf"

# Clean ANSI palette (disabled automatically when stdout is not a TTY)
_USE_COLOR = sys.stdout.isatty() and not os.environ.get("NO_COLOR")


def _c(text: str, code: str) -> str:
    return f"\033[{code}m{text}\033[0m" if _USE_COLOR else text


def _state_badge(state: str) -> str:
    s = str(state or "PENDING").upper()
    colors = {
        "VERIFIED": "1;32",
        "COMPLETED": "32",
        "RUNNING": "1;36",
        "PENDING": "33",
        "BLOCKED": "35",
        "FAILED": "1;31",
    }
    return _c(f"[{s:9s}]", colors.get(s, "37"))


def _print_banner(active_ws: dict[str, Any] | None = None) -> None:
    snap = collect_resource_snapshot()
    mode = snap["operating_mode"]["mode"]
    mode_badge = _c(f" {mode} MODE ", "1;42;30" if mode == "AI-ASSISTED" else "1;44;37")
    svcs = snap["services"]
    r_st = _c("UP", "32") if svcs["router"]["healthy"] else _c("STANDBY", "33")
    d_st = _c("UP", "32") if svcs["dashboard"]["healthy"] else _c("STOPPED", "33")
    b_st = _c("UP", "32") if svcs["visual_brain"]["healthy"] else _c("STOPPED", "33")
    res = snap["resources"]

    print(_c("=" * 78, "36"))
    print(f"  {_c('STRIX PHASE 4.9.2 — COMPLETE PORTABLE CTF EDITION', '1;36')}   {mode_badge}")
    print(_c("-" * 78, "36"))
    print(f"  Home:      {snap['strix_home']}")
    print(f"  Services:  Router :{svcs['router']['port']} [{r_st}] | Dashboard :{svcs['dashboard']['port']} [{d_st}] | Visual Brain :{svcs['visual_brain']['port']}/brain [{b_st}]")
    print(f"  Knowledge: {snap['knowledge_base']['documents']} docs (strix_kb.db) | Tools: {snap['tools']['installed_count']}/{snap['tools']['total_cataloged']} installed | MCPs: {sum(1 for m in snap['mcp_servers'] if m['available'])}/4")
    print(f"  Resources: CPU load {res['cpu_load_1m']} | RAM {res['mem_used_pct']}% ({res['mem_available_mb']} MB free) | Disk {res['disk_free_gb']} GB free")
    if active_ws:
        prog = active_ws.get("progress") or {}
        print(
            f"  Workspace: {_c(active_ws['workspace_id'], '1;33')} — {active_ws.get('title', '')} "
            f"[{active_ws.get('category', '')}] ({active_ws.get('status', '')}, {prog.get('percent', 0)}%)"
        )
    print(_c("=" * 78, "36"))
    print("  Type " + _c('"Start CTF challenge"', "1;32") + " to enter the guided CTF workspace, or " + _c("help", "1;37") + " for all commands.")
    print("")


def _print_workspace_summary(ws: dict[str, Any]) -> None:
    cfg = load_strix_settings()
    print("")
    print(_c("=" * 78, "36"))
    print(f"  {_c('CTF WORKSPACE REPORT', '1;36')} :: {ws['workspace_id']} — {ws['title']}")
    print(_c("-" * 78, "36"))
    print(f"  Category:        {ws.get('category')} (confidence={ws.get('category_confidence')}, tier={ws.get('category_support_tier')})")
    print(f"  Specialists:     {', '.join(ws.get('assigned_specialists') or ['CTF-00'])}")
    print(f"  Mode:            {ws.get('operating_mode')} | Offline Challenge: {ws.get('offline_challenge')}")
    print(f"  Final Status:    {_state_badge(ws.get('status', 'COMPLETED'))}  (elapsed: {ws.get('elapsed_sec')}s)")
    print(f"  Visual Brain:    http://127.0.0.1:{cfg['visual_brain_port']}/brain  (CTF mode)")
    print(f"  Web Dashboard:   http://127.0.0.1:{cfg['dashboard_port']}/")

    confirmed = ws.get("confirmed_flags") or []
    candidates = ws.get("candidate_flags") or []
    print("")
    print(_c("  FLAG INTELLIGENCE:", "1;37"))
    if confirmed:
        for f in confirmed:
            print(f"    {_c('[CONFIRMED / VERIFIED]', '1;32')} {f.get('value')}  (via {f.get('method') or f.get('source')})")
    if candidates:
        for f in candidates:
            print(f"    {_c('[UNVERIFIED CANDIDATE]', '1;33')} {f.get('value')}  (via {f.get('method') or f.get('source')})")
    if not confirmed and not candidates:
        print(f"    {_c('[NO FLAG CONFIRMED]', '33')} Zero flags matched the configured format within bounded Phase 4.9 strategies.")

    g = ws.get("guidance") or {}
    if g.get("incomplete_reason"):
        print(f"\n  {_c('Why incomplete / next steps:', '1;33')} {g['incomplete_reason']}")
    if ws.get("ai_explanation"):
        print(f"\n  {_c('AI-Assisted Interpretation:', '1;35')}\n{ws['ai_explanation']}")
    elif g.get("progressive_hints"):
        print(f"\n  {_c('Progressive Educational Hints:', '1;36')}")
        for idx, h in enumerate(g["progressive_hints"][:4], 1):
            print(f"    {idx}. {h}")

    kb_hits = ws.get("knowledge_matches") or []
    if kb_hits:
        print(f"\n  {_c(f'Knowledge Base References ({len(kb_hits)}):', '1;36')}")
        for km in kb_hits[:4]:
            print(f"    - {km.get('title')} ({km.get('repo')})")

    wf = ws.get("writeup_files") or {}
    if wf.get("markdown"):
        print(f"\n  {_c('Reproducible Writeups Exported:', '1;32')}")
        print(f"    Markdown: {wf.get('markdown')}")
        print(f"    HTML:     {wf.get('html')}")
        print(f"    JSON:     {wf.get('json')}")
    print(_c("=" * 78, "36"))
    print("")


def _print_todo_list(ws: dict[str, Any]) -> None:
    todos = ws.get("todo_list") or []
    prog = ws.get("progress") or {}
    print(f"\n  {_c('TODO Investigation Plan', '1;36')} — {ws['workspace_id']} ({prog.get('completed_or_verified', 0)}/{prog.get('total_tasks', len(todos))} done, {prog.get('percent', 0)}%)")
    for t in todos:
        deps = f" (after {','.join(t['depends_on'])})" if t.get("depends_on") else ""
        print(f"  {t['task_id']} {_state_badge(t['state'])} [{t['specialist_id']}] {t['title']}{deps}")
        if t.get("tool_explanation"):
            print(f"       Tool/Method: {t['tool_explanation']}")
        for obs in (t.get("observations") or [])[:2]:
            print(f"       -> {obs}")
    print("")


def _guided_start_ctf(engine: CTFWorkspaceEngine) -> dict[str, Any] | None:
    print("")
    print(_c("=" * 78, "32"))
    print(_c("  STRIX CTF WORKSPACE — GUIDED CHALLENGE INITIALIZATION", "1;32"))
    print("  Offline challenges do NOT require a URL. Press Enter to skip optional fields.")
    print(_c("-" * 78, "32"))
    try:
        title = input("  1. Challenge title [Student CTF Challenge]: ").strip() or "Student CTF Challenge"
        description = input("  2. Challenge description / clues (optional): ").strip()
        print(f"     Categories: auto, {', '.join(CTF_CATEGORIES)}")
        cat = input("  3. Category [auto]: ").strip().lower()
        if cat in ("", "auto"):
            cat = ""
        files_raw = input("  4. Challenge file/dir path(s), comma-separated (optional): ").strip()
        artifact_paths = [p.strip() for p in files_raw.split(",") if p.strip()]
        inline_text = input("  5. Paste encoded data / cipher / short source snippet (optional): ").strip()
        target_url = input("  6. Authorized isolated CTF lab URL (optional — Enter to skip for offline): ").strip()
        flag_prefix = input("  7. Expected flag prefix e.g. CTF / picoCTF / HTB (Enter = auto): ").strip()
        expected_sha = input("  8. Optional blind SHA-256 hash of expected flag (Enter to skip): ").strip()
    except (EOFError, KeyboardInterrupt):
        print("\n  [Cancelled CTF workspace creation]")
        return None

    print("")
    print(_c("  Initializing CTF Workspace & executing 10-step investigation...", "1;36"))

    def _on_progress(task: dict[str, Any]) -> None:
        obs = (task.get("observations") or [""])[-1]
        tail = f" :: {obs[:90]}" if obs else ""
        print(f"    {task['task_id']} {_state_badge(task['state'])} [{task['specialist_id']}] {task['title']}{tail}")

    ws = engine.start_workspace(
        title=title,
        description=description,
        category_hint=cat,
        artifact_paths=artifact_paths,
        inline_text=inline_text,
        target_url=target_url,
        flag_prefix=flag_prefix,
        expected_flag_sha256=expected_sha,
        progress_cb=_on_progress,
    )
    _print_workspace_summary(ws)
    return ws


def _run_service_script(script_name: str) -> int:
    sp = STRIX_HOME / script_name
    if not sp.is_file():
        print(f"  Error: {sp} not found.")
        return 1
    proc = subprocess.run(["bash", str(sp)], check=False)
    return int(proc.returncode)


def _print_help() -> None:
    print("""
  STRIX Phase 4.9.2 — Integrated Commands
  ----------------------------------------------------------------------------
  Start CTF challenge     Enter the guided 10-step CTF Workspace (offline or lab URL)
  todo / tasks            Show current workspace TODO list (PENDING/RUNNING/COMPLETED/BLOCKED/FAILED/VERIFIED)
  evidence                Show persisted evidence items & artifact SHA-256 hashes
  flags                   Show confirmed vs unverified candidate flags
  explain / hint          Show progressive educational hints, KB refs & incomplete reasons
  ask <question>          Ask about the active challenge (AI-assisted or structured offline fallback)
  report                  Show generated Markdown/HTML/JSON writeup locations & excerpt
  sessions                List all persistent CTF workspace sessions
  resume <workspace_id>   Load & resume a saved CTF workspace checkpoint
  practice                Run the built-in 6-challenge offline training pack inside CTF Workspaces
  kb <query>              Search the 9,425-document offline Security Knowledge Base
  tools                   Show Tool Registry (installed vs missing + pure-Python engines)
  mcp                     Show Phase 4.9 MCP server interfaces (4 servers)
  mode [auto|offline|ai]  Show or switch Operating Profile (OFFLINE vs AI-ASSISTED)
  models [select <name>]  Inspect AI Router (:9092) model pool & select preferred model
  settings [set k v]      View or update persistent STRIX settings
  resources / health      Show CPU, RAM, disk, service status & mode capabilities
  start / stop            Start or stop local STRIX services (Router, Dashboard, Visual Brain)
  dashboard / brain       Display local URLs for Dashboard (:9095) & Visual Brain (:9096/brain)
  help / exit             Show this help or exit STRIX
""")


def run_interactive_shell(*, auto_start_ctf: bool = False) -> int:
    engine = CTFWorkspaceEngine()
    active_ws = engine.get_active_workspace()
    _print_banner(active_ws)

    if auto_start_ctf:
        new_ws = _guided_start_ctf(engine)
        if new_ws:
            active_ws = new_ws

    while True:
        ws_tag = f"({active_ws['workspace_id']})" if active_ws else ""
        try:
            raw = input(f"{_c('strix', '1;36')}{_c(ws_tag, '33')}> ").strip()
        except (EOFError, KeyboardInterrupt):
            print("\nExiting STRIX Phase 4.9.2.")
            return 0
        if not raw:
            continue
        low = raw.lower()

        if low in ("exit", "quit", "q"):
            print("Goodbye — all CTF workspace checkpoints are saved in ctf_projects/.")
            return 0
        if low in ("help", "?", "/help"):
            _print_help()
            continue

        # Natural trigger: "Start CTF challenge"
        if low in ("start ctf challenge", "start ctf", "new ctf", "ctf", "/ctf", "start challenge"):
            new_ws = _guided_start_ctf(engine)
            if new_ws:
                active_ws = new_ws
            continue

        parts = shlex.split(raw)
        cmd = parts[0].lower()
        rest = parts[1:]

        if cmd in ("todo", "tasks"):
            if not active_ws:
                print("  No active CTF workspace yet. Type 'Start CTF challenge' first.")
            else:
                active_ws = engine.load_workspace(active_ws["workspace_id"]) or active_ws
                _print_todo_list(active_ws)
        elif cmd == "evidence":
            if not active_ws:
                print("  No active CTF workspace yet.")
            else:
                evs = active_ws.get("evidence_items") or []
                print(f"\n  Evidence Items ({len(evs)}) for {active_ws['workspace_id']}:")
                for e in evs:
                    print(f"    - [{e.get('evidence_id')}] ({e.get('kind')}) src={e.get('source')} sha256={str(e.get('sha256'))[:16]}...")
                    if e.get("preview"):
                        print(f"      preview: {str(e['preview'])[:140]}")
                print("")
        elif cmd == "flags":
            if not active_ws:
                print("  No active CTF workspace yet.")
            else:
                print(f"\n  Flag Intelligence for {active_ws['workspace_id']}:")
                for f in active_ws.get("confirmed_flags") or []:
                    print(f"    [CONFIRMED]  {f.get('value')}  ({f.get('method') or f.get('source')})")
                for f in active_ws.get("candidate_flags") or []:
                    print(f"    [CANDIDATE]  {f.get('value')}  ({f.get('method') or f.get('source')})")
                for f in active_ws.get("rejected_flags") or []:
                    print(f"    [REJECTED]   {f.get('value')}  ({f.get('reason')})")
                if not (active_ws.get("confirmed_flags") or active_ws.get("candidate_flags")):
                    print("    No confirmed or candidate flags yet.")
                print("")
        elif cmd in ("explain", "hint", "hints"):
            if not active_ws:
                print("  No active CTF workspace yet.")
            else:
                exp = engine.explain_workspace(active_ws["workspace_id"])
                print(f"\n  Mode: {exp.get('mode')} | Summary: {exp.get('summary')}")
                if exp.get("incomplete_reason"):
                    print(f"  Incomplete Reason: {exp['incomplete_reason']}")
                if exp.get("ai_explanation"):
                    print(f"\n  AI Explanation:\n{exp['ai_explanation']}")
                print("\n  Progressive Hints:")
                for idx, h in enumerate(exp.get("progressive_hints") or [], 1):
                    print(f"    {idx}. {h}")
                print("\n  Starter Commands:")
                for c_line in (exp.get("suggested_manual_commands") or [])[:4]:
                    print(f"    $ {c_line}")
                print("")
        elif cmd == "ask":
            if not active_ws:
                print("  Start or resume a CTF workspace first.")
            else:
                q = " ".join(rest).strip() or "Explain the key vulnerability and next steps."
                ans = engine.explain_workspace(active_ws["workspace_id"], question=q)
                print(f"\n  [{ans.get('mode')}] Response:\n{ans.get('answer', '')}\n")
        elif cmd == "report":
            if not active_ws:
                print("  No active CTF workspace yet.")
            else:
                wf = active_ws.get("writeup_files") or {}
                print(json.dumps(wf, indent=2))
                md_p = Path(wf.get("markdown", ""))
                if md_p.is_file():
                    print("\n--- Writeup Preview ---")
                    print(md_p.read_text(encoding="utf-8")[:1500])
        elif cmd == "sessions":
            wss = engine.list_workspaces(limit=20)
            print(f"\n  Saved CTF Workspaces ({len(wss)}):")
            for w in wss:
                print(
                    f"    {w['workspace_id']}  {_state_badge(w['status'])}  [{w['category']}]  "
                    f"'{w['title']}'  (confirmed={w['confirmed_flags_count']}, cand={w['candidate_flags_count']}, {w['elapsed_sec']}s)"
                )
            print("")
        elif cmd == "resume":
            if not rest:
                print("  Usage: resume <workspace_id>  (run 'sessions' to list IDs)")
            else:
                loaded = engine.load_workspace(rest[0])
                if loaded:
                    active_ws = loaded
                    print(f"  Resumed workspace {active_ws['workspace_id']} — {active_ws['title']}")
                    _print_todo_list(active_ws)
                else:
                    print(f"  Workspace '{rest[0]}' not found.")
        elif cmd == "kb":
            q = " ".join(rest).strip() or "CTF cryptography web forensics"
            import knowledge_base as kb
            rows = kb.search_kb(q, limit=6)
            print(f"\n  Knowledge Base Search ('{q}' -> {len(rows)} hits):")
            for r in rows:
                print(f"    - {r.get('title')} [{r.get('source_repo')} | {r.get('domain')}]")
                print(f"      {str(r.get('snippet') or '')[:140]}")
            print("")
        elif cmd == "tools":
            snap = collect_resource_snapshot()["tools"]
            print(f"\n  Tool Registry ({snap['installed_count']}/{snap['total_cataloged']} installed):")
            print(f"    Installed: {', '.join(snap['installed_names'])}")
            print(f"    Missing:   {', '.join(snap['missing_names']) or 'none'}")
            print("    Built-in Pure-Python Solvers: Crypto/XOR/RSA, Zero-Width/PNG/WAV Stego, ZIP/PDF/SQLite/Git/PCAP Forensics, Static RE, ELF Triage.\n")
        elif cmd == "mcp":
            snap = collect_resource_snapshot()
            print("\n  Phase 4.9 MCP Interfaces:")
            for m in snap["mcp_servers"]:
                st = _c("READY", "32") if m["available"] else _c("MISSING", "31")
                print(f"    - {m['name']:20s} ({m['file']}) [{st}]")
            print(f"    Config Template: {STRIX_HOME / 'config' / 'mcp-config.example.json'}\n")
        elif cmd == "mode":
            if rest and rest[0].lower() in ("auto", "offline", "ai"):
                save_strix_settings({"operating_profile": rest[0].lower()})
            mi = detect_operating_mode()
            print(f"\n  Active Mode: {mi['mode']} (preference={mi['profile_preference']})")
            print(f"  Reason:      {mi['reason']}")
            print("  Offline Capabilities:")
            for item in mi["available_offline_capabilities"]:
                print(f"    [OFFLINE OK] {item}")
            print("  AI-Assisted Only Capabilities:")
            for item in mi["ai_assisted_only_capabilities"]:
                print(f"    [AI MODEL]   {item}")
            print("")
        elif cmd == "models":
            if len(rest) >= 2 and rest[0].lower() == "select":
                save_strix_settings({"preferred_model": rest[1]})
                print(f"  Preferred model updated to: {rest[1]}")
            cfg = load_strix_settings()
            rs = query_router_status(cfg["router_port"])
            print(f"\n  AI Router (127.0.0.1:{rs['port']}) Reachable: {rs['reachable']} | Preferred: {cfg['preferred_model']}")
            print(f"  Ready Models ({len(rs['ready_models'])}/{rs['total_models']}): {', '.join(rs['ready_models'][:10]) or 'none (running in Offline Mode)'}\n")
        elif cmd == "settings":
            if len(rest) >= 3 and rest[0].lower() == "set":
                k, raw_v = rest[1], rest[2]
                val: Any = int(raw_v) if raw_v.isdigit() else (raw_v.lower() == "true" if raw_v.lower() in ("true", "false") else raw_v)
                save_strix_settings({k: val})
                print(f"  Updated setting {k} = {val}")
            print(json.dumps(load_strix_settings(), indent=2))
        elif cmd in ("resources", "health", "status"):
            _print_banner(active_ws)
        elif cmd == "start":
            _run_service_script("start_strix.sh")
        elif cmd == "stop":
            _run_service_script("stop_strix.sh")
        elif cmd in ("dashboard", "brain"):
            cfg = load_strix_settings()
            print(f"  Web Dashboard: http://127.0.0.1:{cfg['dashboard_port']}/")
            print(f"  Visual Brain:  http://127.0.0.1:{cfg['visual_brain_port']}/brain")
            print(f"  AI Router:     http://127.0.0.1:{cfg['router_port']}/status")
        elif cmd == "practice":
            pdir = STRIX_HOME / "strix_ctf_practice"
            man = generate_practice_pack(pdir)
            print(f"\n  Running 6-Challenge Offline Training Pack inside STRIX CTF Workspaces ({pdir})...")
            verified_cnt = 0
            for ch in man["challenges"]:
                ws = engine.start_workspace(
                    title=ch["title"],
                    description=ch["hint"],
                    category_hint=ch["category"],
                    artifact_paths=[ch["artifact"]],
                    expected_flag_sha256=ch["expected_flag_sha256"],
                )
                active_ws = ws
                if ws["status"] == "VERIFIED":
                    verified_cnt += 1
                fl = (ws.get("confirmed_flags") or [{}])[0].get("value", "")
                print(f"    {ch['id']} {_state_badge(ws['status'])} [{ws['category']}] {ch['title']} -> {fl} ({ws['elapsed_sec']}s)")
            print(f"  Practice Pack Completed: {verified_cnt}/{len(man['challenges'])} VERIFIED.\n")
        else:
            print(f"  Unknown command '{raw}'. Type 'Start CTF challenge' or 'help'.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="strix",
        description="STRIX Phase 4.9.2 — Complete Portable CTF Edition",
    )
    parser.add_argument("--version", action="store_true", help="Show STRIX Phase 4.9.2 version")
    parser.add_argument("--ctf", action="store_true", help="Launch interactive STRIX directly into Guided CTF Workspace")
    sub = parser.add_subparsers(dest="subcmd")

    p_ctf = sub.add_parser("ctf", help="Run a CTF Workspace non-interactively (or interactively with no flags)")
    p_ctf.add_argument("--title", default="")
    p_ctf.add_argument("--description", default="")
    p_ctf.add_argument("--category", default="")
    p_ctf.add_argument("--artifact", action="append", default=[])
    p_ctf.add_argument("--inline", default="", help="Inline encoded data, cipher, or short source code")
    p_ctf.add_argument("--url", default="", help="Optional authorized isolated CTF lab URL")
    p_ctf.add_argument("--flag-prefix", default="")
    p_ctf.add_argument("--expected-sha256", default="")
    p_ctf.add_argument("--learning-mode", choices=("guided", "practice", "analysis"), default="")
    p_ctf.add_argument("--profile", choices=("quick", "standard", "deep"), default="")
    p_ctf.add_argument("--difficulty", default="")
    p_ctf.add_argument("--json", action="store_true")

    p_st = sub.add_parser("status", help="Show unified STRIX system health, mode & resource snapshot")
    p_st.add_argument("--json", action="store_true")

    p_ses = sub.add_parser("sessions", help="List persistent CTF workspace sessions")
    p_ses.add_argument("--json", action="store_true")

    p_kb = sub.add_parser("kb", help="Search the 9,425-document offline Security Knowledge Base")
    p_kb.add_argument("query", nargs="+")

    p_mod = sub.add_parser("models", help="Inspect AI Router model pool or select model")
    p_mod.add_argument("--select", default="")

    p_set = sub.add_parser("settings", help="Inspect or update persistent STRIX settings")
    p_set.add_argument("--mode", choices=("auto", "offline", "ai"), default="")
    p_set.add_argument("--learning-mode", choices=("guided", "practice", "analysis"), default="")
    p_set.add_argument("--profile", choices=("quick", "standard", "deep"), default="")
    p_set.add_argument("--flag-prefix", default=None)

    p_pr = sub.add_parser("practice", help="Run the 6-challenge offline training pack through CTF Workspaces")
    p_pr.add_argument("--dir", default=str(STRIX_HOME / "strix_ctf_practice"))
    p_pr.add_argument("--json", action="store_true")

    sub.add_parser("start", help="Start local STRIX services (Router, Dashboard, Visual Brain)")
    sub.add_parser("stop", help="Stop local STRIX services")
    sub.add_parser("tools", help="Show installed vs missing CTF tools")
    sub.add_parser("mcp", help="Show Phase 4.9 MCP server interfaces")
    sub.add_parser("resources", help="Show live CPU, RAM & disk metrics")

    args = parser.parse_args(argv)
    if args.version:
        print(f"STRIX Phase {VERSION} (Complete Portable CTF Edition)")
        return 0

    if not args.subcmd:
        return run_interactive_shell(auto_start_ctf=bool(args.ctf))

    engine = CTFWorkspaceEngine()
    if args.subcmd == "ctf":
        if not args.title and not args.artifact and not args.inline and not args.url:
            return run_interactive_shell(auto_start_ctf=True)
        ws = engine.start_workspace(
            title=args.title or "CLI CTF Challenge",
            description=args.description,
            category_hint=args.category,
            artifact_paths=args.artifact,
            inline_text=args.inline,
            target_url=args.url,
            flag_prefix=args.flag_prefix,
            expected_flag_sha256=args.expected_sha256,
            learning_mode=getattr(args, "learning_mode", ""),
            investigation_profile=getattr(args, "profile", ""),
            difficulty_hint=getattr(args, "difficulty", ""),
        )
        if args.json:
            print(json.dumps(ws, indent=2, default=str))
        else:
            _print_todo_list(ws)
            _print_workspace_summary(ws)
        return 0

    if args.subcmd == "status":
        snap = collect_resource_snapshot()
        if args.json:
            print(json.dumps(snap, indent=2))
        else:
            _print_banner(engine.get_active_workspace())
        return 0

    if args.subcmd == "sessions":
        wss = engine.list_workspaces(limit=30)
        if args.json:
            print(json.dumps({"workspaces": wss}, indent=2))
        else:
            for w in wss:
                print(f"{w['workspace_id']}  [{w['status']}]  [{w['category']}]  {w['title']}")
        return 0

    if args.subcmd == "kb":
        import knowledge_base as kb
        q = " ".join(args.query)
        print(json.dumps({"query": q, "results": kb.search_kb(q, limit=8)}, indent=2))
        return 0

    if args.subcmd == "models":
        if args.select:
            save_strix_settings({"preferred_model": args.select})
        cfg = load_strix_settings()
        print(json.dumps({"preferred_model": cfg["preferred_model"], "router": query_router_status(cfg["router_port"])}, indent=2))
        return 0

    if args.subcmd == "settings":
        updates: dict[str, Any] = {}
        if args.mode:
            updates["operating_profile"] = args.mode
        if getattr(args, "learning_mode", ""):
            updates["learning_mode"] = args.learning_mode
        if getattr(args, "profile", ""):
            updates["investigation_profile"] = args.profile
        if args.flag_prefix is not None:
            updates["default_flag_prefix"] = args.flag_prefix
        cfg = save_strix_settings(updates) if updates else load_strix_settings()
        print(json.dumps(cfg, indent=2))
        return 0

    if args.subcmd == "practice":
        man = generate_practice_pack(Path(args.dir).expanduser().resolve())
        results = []
        verified = 0
        for ch in man["challenges"]:
            ws = engine.start_workspace(
                title=ch["title"],
                description=ch["hint"],
                category_hint=ch["category"],
                artifact_paths=[ch["artifact"]],
                expected_flag_sha256=ch["expected_flag_sha256"],
            )
            if ws["status"] == "VERIFIED":
                verified += 1
            results.append({
                "id": ch["id"],
                "workspace_id": ws["workspace_id"],
                "title": ch["title"],
                "category": ws["category"],
                "status": ws["status"],
                "confirmed_flags": [f.get("value") for f in ws.get("confirmed_flags") or []],
                "todo_total": len(ws.get("todo_list") or []),
                "elapsed_sec": ws["elapsed_sec"],
            })
        out = {"verified": verified, "total": len(results), "results": results}
        print(json.dumps(out, indent=2))
        return 0 if verified == len(results) else 1

    if args.subcmd == "start":
        return _run_service_script("start_strix.sh")
    if args.subcmd == "stop":
        return _run_service_script("stop_strix.sh")
    if args.subcmd == "tools":
        print(json.dumps(collect_resource_snapshot()["tools"], indent=2))
        return 0
    if args.subcmd == "mcp":
        print(json.dumps(collect_resource_snapshot()["mcp_servers"], indent=2))
        return 0
    if args.subcmd == "resources":
        print(json.dumps(collect_resource_snapshot()["resources"], indent=2))
        return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
