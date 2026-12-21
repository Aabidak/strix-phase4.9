#!/usr/bin/env bash
# ==============================================================================
# STRIX Phase 4.9.2 — Start Local Services (Router + Dashboard + Visual Brain)
# Safely detects occupied ports and never touches or stops foreign processes.
# Supports custom ports via STRIX_ROUTER_PORT / STRIX_DASHBOARD_PORT /
# STRIX_BRAIN_PORT, or automatic free-port selection via STRIX_AUTO_PORT=1.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export STRIX_HOME="${STRIX_HOME:-$SCRIPT_DIR}"
VENV_PY="$STRIX_HOME/.venv/bin/python"
[[ -x "$VENV_PY" ]] || VENV_PY="$(command -v python3)"

ROUTER_PORT="${STRIX_ROUTER_PORT:-9092}"
DASH_PORT="${STRIX_DASHBOARD_PORT:-9095}"
BRAIN_PORT="${STRIX_BRAIN_PORT:-9096}"
AUTO_PORT="${STRIX_AUTO_PORT:-0}"
LOG_DIR="$STRIX_HOME/logs"
mkdir -p "$LOG_DIR"

# Load optional API keys (untouched YOUR_*_HERE values are auto-skipped)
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

_port_in_use() {
  "$VENV_PY" -c 'import socket, sys
s = socket.socket()
s.settimeout(0.4)
try:
    s.connect(("127.0.0.1", int(sys.argv[1])))
    sys.exit(0)
except OSError:
    sys.exit(1)
finally:
    s.close()' "$1"
}

_pick_free_port() {
  local p="$1"
  while _port_in_use "$p"; do
    p=$((p + 1))
  done
  echo "$p"
}

# 1. Multi-Provider AI Router
if _is_running "$LOG_DIR/router.pid"; then
  echo "[OK] AI Router already running (PID $(cat "$LOG_DIR/router.pid")) on 127.0.0.1:$ROUTER_PORT"
else
  if _port_in_use "$ROUTER_PORT"; then
    if [[ "$AUTO_PORT" == "1" ]]; then
      ROUTER_PORT="$(_pick_free_port $((ROUTER_PORT + 10000)))"
      echo "[INFO] Default router port busy; auto-selected free port 127.0.0.1:$ROUTER_PORT"
    else
      echo "[ERROR] Port 127.0.0.1:$ROUTER_PORT is already in use by another process (untouched)." >&2
      echo "        Run with custom ports: STRIX_ROUTER_PORT=19092 STRIX_DASHBOARD_PORT=19095 STRIX_BRAIN_PORT=19096 ./start_strix.sh" >&2
      echo "        Or auto-select free ports: STRIX_AUTO_PORT=1 ./start_strix.sh" >&2
      exit 1
    fi
  fi
  STRIX_ROUTER_PORT="$ROUTER_PORT" \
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
  if _port_in_use "$DASH_PORT" || _port_in_use "$BRAIN_PORT"; then
    if [[ "$AUTO_PORT" == "1" ]]; then
      DASH_PORT="$(_pick_free_port $((DASH_PORT + 10000)))"
      BRAIN_PORT="$(_pick_free_port $((DASH_PORT + 1)))"
      echo "[INFO] Default UI ports busy; auto-selected free ports 127.0.0.1:$DASH_PORT & :$BRAIN_PORT"
    else
      echo "[ERROR] Port 127.0.0.1:$DASH_PORT or :$BRAIN_PORT is already in use by another process (untouched)." >&2
      echo "        Run with STRIX_AUTO_PORT=1 ./start_strix.sh or specify STRIX_DASHBOARD_PORT / STRIX_BRAIN_PORT." >&2
      exit 1
    fi
  fi
  STRIX_ROUTER_PORT="$ROUTER_PORT" \
  STRIX_DASHBOARD_PORT="$DASH_PORT" \
  STRIX_BRAIN_PORT="$BRAIN_PORT" \
  STRIX_DASHBOARD_PORTS="$DASH_PORT,$BRAIN_PORT" \
  nohup "$VENV_PY" "$STRIX_HOME/skill_dashboard.py" --host 127.0.0.1 --ports "$DASH_PORT,$BRAIN_PORT" \
    >"$LOG_DIR/dashboard_stdout.log" 2>&1 &
  echo $! > "$LOG_DIR/dashboard.pid"
  echo "[START] Dashboard & Visual Brain (PID $!) -> http://127.0.0.1:$DASH_PORT  &  http://127.0.0.1:$BRAIN_PORT/brain"
fi

cat > "$LOG_DIR/active_ports.env" <<EOF
STRIX_ROUTER_PORT=$ROUTER_PORT
STRIX_DASHBOARD_PORT=$DASH_PORT
STRIX_BRAIN_PORT=$BRAIN_PORT
EOF

# Wait cleanly for HTTP readiness (up to 6s)
for _ in $(seq 1 12); do
  r_ok="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$ROUTER_PORT/health" || echo 000)"
  d_ok="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$DASH_PORT/" || echo 000)"
  b_ok="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$BRAIN_PORT/brain" || echo 000)"
  if [[ "$r_ok" == "200" && "$d_ok" == "200" && "$b_ok" == "200" ]]; then
    break
  fi
  sleep 0.5
done

echo "  Health check http://127.0.0.1:$ROUTER_PORT/health -> HTTP ${r_ok:-000}"
echo "  Health check http://127.0.0.1:$DASH_PORT/ -> HTTP ${d_ok:-000}"
echo "  Health check http://127.0.0.1:$BRAIN_PORT/brain -> HTTP ${b_ok:-000}"
