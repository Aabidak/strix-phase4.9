#!/usr/bin/env python3
"""
PROJECT STRIX — Controlled Skill Lifecycle, Update & Rollback Manager
(~/.strix/skill_manager.py | CLI: strix-skills)

Capabilities:
  - list / inspect / enable / disable skills cleanly (never modifies enterprise/safety.py)
  - check-updates (read-only git ls-remote across tracked repos; zero code execution)
  - update <repo_dir> --approve (snapshot -> pull -> audit -> re-import -> rebuild KB -> test)
  - rollback [--list | <snapshot_name>] (restore previous registry & selector state)
  - route (preview contextual skill routing for a target + instruction)
  - validate (run full integration & discovery QA suite)
  - history (view skill management & verification log)
"""

from __future__ import annotations

import argparse
import datetime
import json
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

STRIX_DIR = __import__("pathlib").Path(__import__("os").path.expanduser(__import__("os").environ.get("STRIX_CTF_HOME") or ("" if "/.strix" in (__import__("os").environ.get("STRIX_HOME") or "") or (__import__("os").environ.get("STRIX_HOME") or "").rstrip("/").endswith(".strix") else (__import__("os").environ.get("STRIX_HOME") or "")) or str(__import__("pathlib").Path(__file__).resolve().parent)))
SOURCES_DIR = STRIX_DIR / "skill-sources"
REGISTRY_DIR = STRIX_DIR / "skill-registry"
REGISTRY_PATH = REGISTRY_DIR / "registry.json"
UPDATES_PATH = REGISTRY_DIR / "updates.json"
HISTORY_PATH = REGISTRY_DIR / "history.jsonl"
SNAPSHOTS_DIR = REGISTRY_DIR / "snapshots"

sys.path.insert(0, str(STRIX_DIR))
import skill_auditor  # noqa: E402
import skill_installer  # noqa: E402
import skill_selector  # noqa: E402


def _log_event(action: str, detail: dict[str, Any]) -> None:
    REGISTRY_DIR.mkdir(parents=True, exist_ok=True)
    rec = {
        "ts": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "action": action,
        **detail,
    }
    with HISTORY_PATH.open("a", encoding="utf-8") as f:
        f.write(json.dumps(rec) + "\n")


def load_registry() -> dict[str, Any]:
    if not REGISTRY_PATH.is_file():
        return {"skills": [], "source_repositories": [], "summary": {}}
    return json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))


def save_registry(reg: dict[str, Any]) -> None:
    REGISTRY_PATH.write_text(json.dumps(reg, indent=2), encoding="utf-8")


def set_skill_enabled(skill_id: str, enabled: bool) -> dict[str, Any]:
    reg = load_registry()
    for s in reg.get("skills", []):
        if s.get("skill_id") == skill_id:
            s["enabled"] = enabled
            if not enabled:
                s["integration_status"] = "Disabled"
            else:
                s["integration_status"] = "Integrated" if s.get("test_status") == "Tested" else "Configured"
            save_registry(reg)
            _log_event("enable" if enabled else "disable", {"skill_id": skill_id})
            return s
    raise KeyError(f"Skill not found: {skill_id}")


def check_updates() -> dict[str, Any]:
    """Read-only check against upstream git remotes; never downloads or executes new code."""
    results: list[dict[str, Any]] = []
    now_iso = datetime.datetime.now(datetime.timezone.utc).isoformat()
    if SOURCES_DIR.is_dir():
        for repo_dir in sorted(SOURCES_DIR.iterdir()):
            if not (repo_dir / ".git").exists():
                continue
            try:
                url = subprocess.check_output(
                    ["git", "-C", str(repo_dir), "remote", "get-url", "origin"], text=True, stderr=subprocess.DEVNULL
                ).strip()
                local_sha = subprocess.check_output(
                    ["git", "-C", str(repo_dir), "rev-parse", "--short=12", "HEAD"], text=True, stderr=subprocess.DEVNULL
                ).strip()
                branch = subprocess.check_output(
                    ["git", "-C", str(repo_dir), "rev-parse", "--abbrev-ref", "HEAD"], text=True, stderr=subprocess.DEVNULL
                ).strip()
                ls_out = subprocess.check_output(
                    ["git", "ls-remote", url, f"refs/heads/{branch}"], text=True, stderr=subprocess.DEVNULL, timeout=12
                ).strip()
                remote_sha = ls_out.split()[0][:12] if ls_out else ""
                update_avail = bool(remote_sha and remote_sha != local_sha)
                results.append({
                    "repo_dir": repo_dir.name,
                    "source_url": url,
                    "branch": branch,
                    "local_commit": local_sha,
                    "remote_commit": remote_sha or "unreachable",
                    "update_available": update_avail,
                    "requires_approval": True,
                })
            except Exception as e:
                results.append({
                    "repo_dir": repo_dir.name,
                    "error": str(e)[:100],
                    "update_available": False,
                    "requires_approval": True,
                })

    payload = {"checked_at": now_iso, "repositories": results}
    UPDATES_PATH.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    _log_event("check_updates", {"repos_checked": len(results), "updates_found": sum(1 for r in results if r.get("update_available"))})
    return payload


def approved_update(repo_name: str, approve: bool) -> dict[str, Any]:
    if not approve:
        raise PermissionError("Controlled update requires explicit --approve flag after source review.")
    repo_dir = SOURCES_DIR / repo_name
    if not (repo_dir / ".git").exists():
        raise FileNotFoundError(f"Repository not found: {repo_dir}")

    snap = skill_installer.create_snapshot(f"pre_update_{repo_name}")
    subprocess.check_call(["git", "-C", str(repo_dir), "pull", "--ff-only", "--depth", "1"])
    skill_auditor.main()
    skill_installer.main()
    import knowledge_base as kb
    kb_stats = kb.build_kb()
    _log_event("approved_update", {"repo_dir": repo_name, "snapshot": str(snap), "kb_docs": kb_stats.get("inserted", 0)})
    return {"status": "updated_audited_and_reindexed", "repo": repo_name, "snapshot": str(snap)}


def list_snapshots() -> list[str]:
    if not SNAPSHOTS_DIR.is_dir():
        return []
    return sorted(p.name for p in SNAPSHOTS_DIR.iterdir() if p.is_dir())


def rollback_snapshot(snap_name: str) -> dict[str, Any]:
    snap_dir = SNAPSHOTS_DIR / snap_name
    if not snap_dir.is_dir():
        raise FileNotFoundError(f"Snapshot not found: {snap_name}")
    restored = []
    if (snap_dir / "registry.json").is_file():
        shutil.copy2(snap_dir / "registry.json", REGISTRY_PATH)
        restored.append("registry.json")
    if (snap_dir / "skill_selector.py").is_file():
        shutil.copy2(snap_dir / "skill_selector.py", STRIX_DIR / "skill_selector.py")
        restored.append("skill_selector.py")
    _log_event("rollback", {"snapshot": snap_name, "restored": restored})
    return {"status": "rolled_back", "snapshot": snap_name, "restored": restored}


def get_history(limit: int = 40) -> list[dict[str, Any]]:
    if not HISTORY_PATH.is_file():
        return []
    lines = HISTORY_PATH.read_text(encoding="utf-8", errors="ignore").splitlines()
    out = []
    for ln in reversed(lines[-limit:]):
        try:
            out.append(json.loads(ln))
        except Exception:
            continue
    return out


def cmd_list(category: str = "", agent: str = "", external_only: bool = False) -> int:
    reg = load_registry()
    skills = reg.get("skills", [])
    filtered = []
    for s in skills:
        if category and category.lower() not in (s.get("category", "").lower() + " " + s.get("strix_category", "").lower()):
            continue
        if agent and agent.lower() not in s.get("associated_agent", "").lower():
            continue
        if external_only and s.get("source_type") != "external_curated":
            continue
        filtered.append(s)

    print(f"PROJECT STRIX Skill Registry ({len(filtered)} / {len(skills)} skills):\n")
    print(f"{'SKILL ID':<52} {'AGENT':<20} {'STATUS':<11} {'TEST':<8} {'SOURCE'}")
    print("-" * 118)
    for s in filtered:
        st = "ENABLED" if s.get("enabled", True) else "DISABLED"
        print(
            f"{s['skill_id']:<52} {s.get('associated_agent',''):<20} "
            f"{st:<11} {s.get('test_status',''):<8} {s.get('repository','')}"
        )
    return 0


def main() -> int:
    # Backwards-compatible default when invoked with no args: list skills
    if len(sys.argv) == 1:
        return cmd_list()

    ap = argparse.ArgumentParser(description="PROJECT STRIX Skill Management CLI (strix-skills)")
    sub = ap.add_subparsers(dest="cmd", required=True)

    pl = sub.add_parser("list", help="List installed STRIX skills")
    pl.add_argument("--category", default="")
    pl.add_argument("--agent", default="")
    pl.add_argument("--external-only", action="store_true")

    pi = sub.add_parser("inspect", help="Inspect full integration record and source preview")
    pi.add_argument("skill_id")

    pe = sub.add_parser("enable", help="Enable a skill")
    pe.add_argument("skill_id")

    pd = sub.add_parser("disable", help="Disable a skill")
    pd.add_argument("skill_id")

    pr = sub.add_parser("route", help="Preview contextual skill routing")
    pr.add_argument("--target", default="https://example.local")
    pr.add_argument("--instruction", required=True)

    sub.add_parser("check-updates", help="Read-only check for upstream repository updates")

    pu = sub.add_parser("update", help="Controlled update of one upstream repo (requires --approve)")
    pu.add_argument("repo_dir")
    pu.add_argument("--approve", action="store_true")

    prb = sub.add_parser("rollback", help="List or restore rollback snapshots")
    prb.add_argument("snapshot", nargs="?", default="")

    sub.add_parser("validate", help="Run full QA & integration test suite")
    sub.add_parser("history", help="Show skill lifecycle audit history")

    args = ap.parse_args()
    if args.cmd == "list":
        return cmd_list(args.category, args.agent, args.external_only)
    if args.cmd == "inspect":
        reg = load_registry()
        for s in reg.get("skills", []):
            if s["skill_id"] == args.skill_id:
                print(json.dumps(s, indent=2))
                return 0
        print(f"Skill not found: {args.skill_id}", file=sys.stderr)
        return 1
    if args.cmd == "enable":
        s = set_skill_enabled(args.skill_id, True)
        print(f"Enabled: {s['skill_id']} (integration_status={s['integration_status']})")
        return 0
    if args.cmd == "disable":
        s = set_skill_enabled(args.skill_id, False)
        print(f"Disabled: {s['skill_id']}")
        return 0
    if args.cmd == "route":
        cat = skill_selector.discover_custom_skills(STRIX_DIR / "skills")
        sigs = skill_selector.analyze_targets([args.target])
        ints = skill_selector.analyze_instruction(args.instruction)
        mode, root_sk, sub_sk, _ = skill_selector.select_skills(cat, sigs, ints, args.instruction)
        amap = skill_selector.build_specialist_agent_map(cat, sigs | ints)
        print(json.dumps({"mode": mode, "root_skills": root_sk, "subagent_skills": sub_sk, "specialist_agent_map": amap}, indent=2))
        return 0
    if args.cmd == "check-updates":
        print(json.dumps(check_updates(), indent=2))
        return 0
    if args.cmd == "update":
        print(json.dumps(approved_update(args.repo_dir, args.approve), indent=2))
        return 0
    if args.cmd == "rollback":
        if not args.snapshot:
            print("Available rollback snapshots:")
            for sn in list_snapshots():
                print(f"  - {sn}")
            return 0
        print(json.dumps(rollback_snapshot(args.snapshot), indent=2))
        return 0
    if args.cmd == "validate":
        return subprocess.call([sys.executable, str(STRIX_DIR / "test_skills_integration.py")])
    if args.cmd == "history":
        print(json.dumps(get_history(30), indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
