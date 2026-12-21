#!/usr/bin/env bash
# ==============================================================================
# STRIX Phase 4.9 — Start Local Services (Router + Skill/CTF Dashboard + Visual Brain)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export STRIX_HOME="${STRIX_HOME:-$SCRIPT_DIR}"
VENV_PY="$STRIX_HOME/.venv/bin/python"
[[ -x "$VENV_PY" ]] || VENV_PY="python3"

ROUTER_PORT="${STRIX_ROUTER_PORT:-9092}"
DASH_PORT="${STRIX_DASHBOARD_PORT:-9095}"
BRAIN_PORT="${STRIX_BRAIN_PORT:-9096}"
LOG_DIR="$STRIX_HOME/logs"
mkdir -p "$LOG_DIR"

# Load optional API keys (untouched YOUR_*_API_KEY_HERE values are auto-skipped)
if [[ -f "$STRIX_HOME/config/api_keys.env" ]]; then
  set -a
  # shellcheck disable=SC1091
  source "$STRIX_HOME/config/api_keys.env"
  set +a
fi

_is_running() {
  local pid_file="$1"
  [[ -f "$pid_file" ]] && kill -0 "$(cat "$pid_file" 2>/dev/null)" 2>/dev/null
}

# 1. Multi-Provider AI Router
if _is_running "$LOG_DIR/router.pid"; then
  echo "[OK] AI Router already running (PID $(cat "$LOG_DIR/router.pid")) on 127.0.0.1:$ROUTER_PORT"
else
  STRIX_ROUTER_LOG_FILE="$LOG_DIR/strix_router.log" \
  STRIX_ROUTER_STATE_FILE="$LOG_DIR/router_slot_state.json" \
  nohup "$VENV_PY" "$STRIX_HOME/strix_router.py" "$ROUTER_PORT" \
    >"$LOG_DIR/router_stdout.log" 2>&1 &
  echo $! > "$LOG_DIR/router.pid"
  echo "[START] AI Router (PID $!) -> http://127.0.0.1:$ROUTER_PORT/status"
fi

# 2. Unified Skill/CTF Dashboard & Visual Brain
if _is_running "$LOG_DIR/dashboard.pid"; then
  echo "[OK] Dashboard & Visual Brain already running (PID $(cat "$LOG_DIR/dashboard.pid")) on 127.0.0.1:$DASH_PORT,$BRAIN_PORT"
else
  STRIX_DASHBOARD_PORTS="$DASH_PORT,$BRAIN_PORT" \
  nohup "$VENV_PY" "$STRIX_HOME/skill_dashboard.py" --host 127.0.0.1 --ports "$DASH_PORT,$BRAIN_PORT" \
    >"$LOG_DIR/dashboard_stdout.log" 2>&1 &
  echo $! > "$LOG_DIR/dashboard.pid"
  echo "[START] Dashboard & Visual Brain (PID $!) -> http://127.0.0.1:$DASH_PORT  &  http://127.0.0.1:$BRAIN_PORT/brain"
fi

# Wait briefly and check HTTP readiness
sleep 2
for url in "http://127.0.0.1:$ROUTER_PORT/health" "http://127.0.0.1:$DASH_PORT/" "http://127.0.0.1:$BRAIN_PORT/brain"; do
  code="$(curl -s -o /dev/null -w '%{http_code}' --max-time 4 "$url" || echo 000)"
  echo "  Health check $url -> HTTP $code"
done
