#!/usr/bin/env bash
# ==============================================================================
# STRIX Phase 4.9 — Portable Installation & CTF Health Doctor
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
echo "  STRIX Phase 4.9 — Installation & CTF Health Doctor"
echo "  STRIX_HOME: $STRIX_HOME"
echo "================================================================"

check "1. Python & virtualenv packages (fastapi, uvicorn, PIL, yaml, markdown)" \
  "$VENV_PY" -c "import fastapi, uvicorn, pydantic, PIL, yaml, markdown, openpyxl"

check "2. CTF Intelligence Node package imports cleanly" \
  "$VENV_PY" -c "import sys; sys.path.insert(0, '$STRIX_HOME'); import ctf; assert len(ctf.CTF_SPECIALISTS) == 12"

check "3. Knowledge Base SQLite (strix_kb.db) readable & populated" \
  "$VENV_PY" -c "import sqlite3; c=sqlite3.connect('$STRIX_HOME/knowledge-base/strix_kb.db'); n=c.execute('SELECT COUNT(*) FROM docs').fetchone()[0]; assert n >= 5000, n"

check "4. Router skips untouched YOUR_*_API_KEY_HERE placeholders safely" \
  "$VENV_PY" -c "import os, sys; sys.path.insert(0, '$STRIX_HOME'); os.environ['GROQ_API_KEY']='YOUR_GROQ_API_KEY_HERE'; import strix_router as r; assert r.load_key('GROQ_API_KEY', cli_cfg_path='/nonexistent', launcher_path='/nonexistent', rc_paths=()) == ''"

check "5. CLI status & tool inventory (strix-ctf status)" \
  "$VENV_PY" "$STRIX_HOME/bin/strix-ctf" status --json

check "6. Instant multi-layer decoder (strix-ctf decode)" \
  "$VENV_PY" -c "import subprocess, json; out=subprocess.check_output(['$VENV_PY', '$STRIX_HOME/bin/strix-ctf', 'decode', 'Q1RGe3N0cml4X2RlY29kZX0=']); d=json.loads(out); assert any('CTF{strix_decode}' in x['decoded'] for x in d['layered_decodes'])"

check "7. Educational De Bruijn cyclic create & find (strix-ctf cyclic)" \
  "$VENV_PY" -c "import subprocess, json; out=subprocess.check_output(['$VENV_PY', '$STRIX_HOME/bin/strix-ctf', 'cyclic', 'find', 'baaa']); d=json.loads(out); assert d['found'] and d['offset'] == 4"

check "8. Offline 6-Challenge CTF Practice Pack solves 6/6" \
  bash -c 'tmp=$(mktemp -d); trap "rm -rf $tmp" EXIT; "$1" "$2/bin/strix-ctf" practice --dir "$tmp/prac" --verify --report "$tmp/rep" && ls "$tmp/rep/PRAC-01_writeup.md" "$tmp/rep/PRAC-01_writeup.html"' _ "$VENV_PY" "$STRIX_HOME"

# Optional live HTTP checks if services were started
if [[ "${VERIFY_LIVE_SERVICES:-0}" == "1" ]] || curl -s -o /dev/null --max-time 1 "http://127.0.0.1:$DASH_PORT/" 2>/dev/null; then
  check "9. Live AI Router HTTP 200 (127.0.0.1:$ROUTER_PORT/health)" \
    bash -c '[[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$ROUTER_PORT"'/health")" == "200" ]]'
  check "10. Live Skill/CTF Dashboard & Visual Brain HTTP 200 (:$DASH_PORT & :$BRAIN_PORT/brain)" \
    bash -c '[[ "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$DASH_PORT"'/")" == "200" && "$(curl -s -o /dev/null -w "%{http_code}" --max-time 4 "http://127.0.0.1:'"$BRAIN_PORT"'/brain")" == "200" ]]'
else
  echo "  [INFO] Local web services not started yet (optional). Start anytime with: ./start_strix.sh"
fi

echo "================================================================"
echo "  RESULT: $PASS passed, $FAIL failed"
echo "================================================================"
[[ "$FAIL" -eq 0 ]]
