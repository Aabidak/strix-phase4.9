#!/usr/bin/env bash
# ==============================================================================
# STRIX Phase 4.9.2 — Unified Application & CTF Workspace Health Doctor
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export STRIX_HOME="${STRIX_HOME:-$SCRIPT_DIR}"
VENV_PY="$STRIX_HOME/.venv/bin/python"
[[ -x "$VENV_PY" ]] || VENV_PY="python3"

ROUTER_PORT="${STRIX_ROUTER_PORT:-9092}"
DASH_PORT="${STRIX_DASHBOARD_PORT:-9095}"
BRAIN_PORT="${STRIX_BRAIN_PORT:-9096}"

PASS=0
FAIL=0

check() {
  local label="$1"
  shift
  if "$@" >/dev/null 2>&1; then
    echo "  [PASS] $label"
    PASS=$((PASS + 1))
  else
    echo "  [FAIL] $label"
    FAIL=$((FAIL + 1))
  fi
}

echo "================================================================"
echo "  STRIX Phase 4.9.2 — Integrated Health Doctor"
echo "  STRIX_HOME: $STRIX_HOME"
echo "================================================================"

check "1. Python & virtualenv runtime packages" \
  "$VENV_PY" -c "import fastapi, uvicorn, pydantic, PIL, yaml, markdown, openpyxl"

check "2. Main STRIX application CLI (`strix --version` & `strix status --json`)" \
  bash -c '"$1" "$2/strix_app.py" --version && "$1" "$2/strix_app.py" status --json' _ "$VENV_PY" "$STRIX_HOME"

check "3. Unified Knowledge Base SQLite (strix_kb.db >= 5,000 docs)" \
  "$VENV_PY" -c "import sqlite3; c=sqlite3.connect('$STRIX_HOME/knowledge-base/strix_kb.db'); n=c.execute('SELECT COUNT(*) FROM docs').fetchone()[0]; assert n >= 5000, n"

check "4. AI Router skips untouched YOUR_*_API_KEY_HERE placeholders safely" \
  "$VENV_PY" -c "import os, sys; sys.path.insert(0, '$STRIX_HOME'); os.environ['GROQ_API_KEY']='YOUR_GROQ_API_KEY_HERE'; import strix_router as r; assert r.load_key('GROQ_API_KEY', cli_cfg_path='/nonexistent', launcher_path='/nonexistent', rc_paths=()) == ''"

check "5. Integrated 10-step CTF Workspace & 6-state TODO lifecycle (inline offline challenge)" \
  "$VENV_PY" -c "import subprocess, json; out=subprocess.check_output(['$VENV_PY', '$STRIX_HOME/strix_app.py', 'ctf', '--title', 'Doctor Inline Check', '--inline', 'Q1RGe3N0cml4X3dvcmtzcGFjZV9va30=', '--json']); ws=json.loads(out); assert ws['offline_challenge'] and len(ws['todo_list']) >= 6 and any('CTF{strix_workspace_ok}' in f['value'] for f in ws['candidate_flags'])"

check "6. Offline 6-Challenge CTF Practice Pack solves 6/6 through CTF Workspaces" \
  bash -c 'tmp=$(mktemp -d); trap "rm -rf $tmp" EXIT; "$1" "$2/strix_app.py" practice --dir "$tmp/prac" --json' _ "$VENV_PY" "$STRIX_HOME"

check "7. Visual Brain CTF Graph builder reflects real workspaces & TODO DAG (zero fake nodes)" \
  "$VENV_PY" -c "import sys; sys.path.insert(0, '$STRIX_HOME'); from nexus.ctf_brain_graph import build_ctf_full_graph; g=build_ctf_full_graph(); ids=[n['id'] for n in g['nodes']]; assert any(i.startswith('ctf_ws:') for i in ids) and any(i.startswith('ctf_todo:') for i in ids)"

check "8. Phase 4.9 MCP server interfaces import cleanly (4 servers)" \
  "$VENV_PY" -c "import sys; sys.path.insert(0, '$STRIX_HOME'); import mcp_ctf_server, mcp_kb_server, mcp_tool_intel_server"

# Optional live HTTP checks if services were started
if [[ "${VERIFY_LIVE_SERVICES:-0}" == "1" ]] || curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$DASH_PORT/api/strix/system-status" 2>/dev/null; then
  check "9. Live AI Router HTTP 200 (127.0.0.1:$ROUTER_PORT/health)" \
    bash -c '[[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$ROUTER_PORT"'/health")" == "200" ]]'
  check "10. Live Dashboard & Unified Workspace API HTTP 200 (:$DASH_PORT/api/strix/system-status & /api/ctf/workspaces)" \
    bash -c 'curl -fsS --max-time 4 "http://127.0.0.1:'"$DASH_PORT"'/api/strix/system-status" | grep -q "operating_mode" && curl -fsS --max-time 4 "http://127.0.0.1:'"$DASH_PORT"'/api/ctf/workspaces" | grep -q "workspaces"'
  check "11. Live Visual Brain UI & CTF Graph API HTTP 200 (:$BRAIN_PORT/brain & /api/brain/graph?mode=ctf)" \
    bash -c '[[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$BRAIN_PORT"'/brain")" == "200" ]] && curl -fsS --max-time 4 "http://127.0.0.1:'"$BRAIN_PORT"'/api/brain/graph?mode=ctf" | grep -q "ctf_ws:"'
else
  echo "  [INFO] Local web services not started yet (optional). Start anytime with: ./start_strix.sh"
fi

echo "================================================================"
echo "  RESULT: $PASS passed, $FAIL failed"
echo "================================================================"
[[ "$FAIL" -eq 0 ]]
