#!/usr/bin/env bash
# ==============================================================================
# STRIX Hybrid CTF V1 (V1.0.0) [Strix_Hybrid-CTF_V1] — Start Local Services (Router + Dashboard + Visual Brain)
# ==============================================================================
# Dedicated isolated default ports:
#   - Router:       127.0.0.1:9192  (override: STRIX_CTF_ROUTER_PORT)
#   - Dashboard:    127.0.0.1:9195  (override: STRIX_CTF_DASHBOARD_PORT)
#   - Visual Brain: 127.0.0.1:9196  (override: STRIX_CTF_BRAIN_PORT)
#
# Never touches Enterprise ports (9092/9095/9096) or foreign processes.
# Supports automatic free-port selection via STRIX_AUTO_PORT=1.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export STRIX_CTF_HOME="${STRIX_CTF_HOME:-$SCRIPT_DIR}"
export STRIX_HOME="$STRIX_CTF_HOME"

VENV_PY="$STRIX_CTF_HOME/.venv/bin/python"
[[ -x "$VENV_PY" ]] || VENV_PY="$(command -v python3)"

_EXPLICIT_ROUTER_PORT="${STRIX_CTF_ROUTER_PORT:-${STRIX_ROUTER_PORT:-}}"
_EXPLICIT_DASH_PORT="${STRIX_CTF_DASHBOARD_PORT:-${STRIX_DASHBOARD_PORT:-}}"
_EXPLICIT_BRAIN_PORT="${STRIX_CTF_BRAIN_PORT:-${STRIX_BRAIN_PORT:-}}"
ROUTER_PORT="${_EXPLICIT_ROUTER_PORT:-9192}"
DASH_PORT="${_EXPLICIT_DASH_PORT:-9195}"
BRAIN_PORT="${_EXPLICIT_BRAIN_PORT:-9196}"
AUTO_PORT="${STRIX_AUTO_PORT:-0}"
LOG_DIR="$STRIX_CTF_HOME/logs"
mkdir -p "$LOG_DIR"

# Safeguard: never collide with Enterprise ports 9092/9095/9096
for p in "$ROUTER_PORT" "$DASH_PORT" "$BRAIN_PORT"; do
  if [[ "$p" == "9092" || "$p" == "9095" || "$p" == "9096" ]]; then
    echo "[ERROR] Refusing reserved Enterprise port $p. Use STRIX CTF ports (default 9192/9195/9196)." >&2
    exit 1
  fi
done

# Load optional .env, router_keys.env, and config/api_keys.env (untouched YOUR_*_HERE values are auto-skipped)
for env_file in "$STRIX_CTF_HOME/.env" "$STRIX_CTF_HOME/router_keys.env" "$STRIX_CTF_HOME/config/api_keys.env"; do
  if [[ -f "$env_file" ]]; then
    set -a
    # shellcheck disable=SC1090
    source "$env_file"
    set +a
  fi
done

# Preserve explicit caller port overrides over .env defaults
ROUTER_PORT="${_EXPLICIT_ROUTER_PORT:-${STRIX_CTF_ROUTER_PORT:-${STRIX_ROUTER_PORT:-$ROUTER_PORT}}}"
DASH_PORT="${_EXPLICIT_DASH_PORT:-${STRIX_CTF_DASHBOARD_PORT:-${STRIX_DASHBOARD_PORT:-$DASH_PORT}}}"
BRAIN_PORT="${_EXPLICIT_BRAIN_PORT:-${STRIX_CTF_BRAIN_PORT:-${STRIX_BRAIN_PORT:-$BRAIN_PORT}}}"

_is_running() {
  local pid_file="$1"
  [[ -f "$pid_file" ]] || return 1
  local pid
  pid="$(cat "$pid_file" 2>/dev/null || true)"
  [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null || return 1
  "$VENV_PY" -c 'import os, sys
from pathlib import Path
pid, root = sys.argv[1], sys.argv[2].rstrip(os.sep)
p = Path("/proc") / pid
try:
    raw = (p / "cmdline").read_bytes().split(b"\x00")
except OSError:
    sys.exit(1)
for tok in raw:
    s = tok.decode("utf-8", errors="ignore").strip().strip("\"\x27")
    if not s:
        continue
    vals = [s]
    if "=" in s:
        vals.append(s.split("=", 1)[1].strip("\"\x27"))
    for v in vals:
        if v == root or v.startswith(root + os.sep):
            sys.exit(0)
try:
    cwd = str((p / "cwd").resolve())
    if cwd == root or cwd.startswith(root + os.sep):
        sys.exit(0)
except OSError:
    pass
sys.exit(1)' "$pid" "$STRIX_CTF_HOME"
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
  while _port_in_use "$p" || [[ "$p" == "9092" || "$p" == "9095" || "$p" == "9096" ]]; do
    p=$((p + 1))
  done
  echo "$p"
}

# 1. Multi-Provider AI Router (default :9192)
if _is_running "$LOG_DIR/router.pid"; then
  echo "[OK] STRIX Hybrid CTF AI Router already running (PID $(cat "$LOG_DIR/router.pid")) on 127.0.0.1:$ROUTER_PORT"
else
  if _port_in_use "$ROUTER_PORT"; then
    if [[ "$AUTO_PORT" == "1" ]]; then
      ROUTER_PORT="$(_pick_free_port $((ROUTER_PORT + 10000)))"
      echo "[INFO] Default router port busy; auto-selected free port 127.0.0.1:$ROUTER_PORT"
    else
      echo "[ERROR] Port 127.0.0.1:$ROUTER_PORT is already in use by another process (untouched)." >&2
      echo "        Run with STRIX_AUTO_PORT=1 ./start_strix_ctf.sh or custom STRIX_CTF_ROUTER_PORT." >&2
      exit 1
    fi
  fi
  _rpid="$(STRIX_CTF_HOME="$STRIX_CTF_HOME" \
    STRIX_HOME="$STRIX_CTF_HOME" \
    STRIX_CTF_MODE="1" \
    MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}" \
    STRIX_CTF_ROUTER_PORT="$ROUTER_PORT" \
    STRIX_ROUTER_PORT="$ROUTER_PORT" \
    STRIX_ROUTER_LOG_FILE="$LOG_DIR/strix_ctf_router.log" \
    STRIX_ROUTER_STATE_FILE="$LOG_DIR/router_slot_state.json" \
    "$VENV_PY" -c 'import os,subprocess,sys
log=open(sys.argv[1],"ab")
devnull=open(os.devnull,"rb")
p=subprocess.Popen(sys.argv[2:],stdin=devnull,stdout=log,stderr=log,close_fds=True,start_new_session=True)
print(p.pid)' "$LOG_DIR/router_stdout.log" "$VENV_PY" "$STRIX_CTF_HOME/strix_router.py" "$ROUTER_PORT")"
  echo "$_rpid" > "$LOG_DIR/router.pid"
  echo "[START] STRIX Hybrid CTF AI Router (PID $_rpid) -> http://127.0.0.1:$ROUTER_PORT/status"
fi

# 2. Unified Dashboard & Visual Brain (default :9195 & :9196)
if _is_running "$LOG_DIR/dashboard.pid"; then
  echo "[OK] STRIX Hybrid CTF Dashboard & Visual Brain already running (PID $(cat "$LOG_DIR/dashboard.pid")) on 127.0.0.1:$DASH_PORT,$BRAIN_PORT"
else
  if _port_in_use "$DASH_PORT" || _port_in_use "$BRAIN_PORT"; then
    if [[ "$AUTO_PORT" == "1" ]]; then
      DASH_PORT="$(_pick_free_port $((DASH_PORT + 10000)))"
      BRAIN_PORT="$(_pick_free_port $((DASH_PORT + 1)))"
      echo "[INFO] Default UI ports busy; auto-selected free ports 127.0.0.1:$DASH_PORT & :$BRAIN_PORT"
    else
      echo "[ERROR] Port 127.0.0.1:$DASH_PORT or :$BRAIN_PORT is already in use by another process (untouched)." >&2
      echo "        Run with STRIX_AUTO_PORT=1 ./start_strix_ctf.sh or custom STRIX_CTF_DASHBOARD_PORT / STRIX_CTF_BRAIN_PORT." >&2
      exit 1
    fi
  fi
  _dpid="$(STRIX_CTF_HOME="$STRIX_CTF_HOME" \
    STRIX_HOME="$STRIX_CTF_HOME" \
    STRIX_CTF_MODE="1" \
    MALLOC_ARENA_MAX="${MALLOC_ARENA_MAX:-2}" \
    STRIX_CTF_ROUTER_PORT="$ROUTER_PORT" \
    STRIX_ROUTER_PORT="$ROUTER_PORT" \
    STRIX_CTF_DASHBOARD_PORT="$DASH_PORT" \
    STRIX_DASHBOARD_PORT="$DASH_PORT" \
    STRIX_CTF_BRAIN_PORT="$BRAIN_PORT" \
    STRIX_BRAIN_PORT="$BRAIN_PORT" \
    STRIX_DASHBOARD_PORTS="$DASH_PORT,$BRAIN_PORT" \
    "$VENV_PY" -c 'import os,subprocess,sys
log=open(sys.argv[1],"ab")
devnull=open(os.devnull,"rb")
p=subprocess.Popen(sys.argv[2:],stdin=devnull,stdout=log,stderr=log,close_fds=True,start_new_session=True)
print(p.pid)' "$LOG_DIR/dashboard_stdout.log" "$VENV_PY" "$STRIX_CTF_HOME/skill_dashboard.py" --host 127.0.0.1 --ports "$DASH_PORT,$BRAIN_PORT")"
  echo "$_dpid" > "$LOG_DIR/dashboard.pid"
  echo "[START] STRIX Hybrid CTF Dashboard & Visual Brain (PID $_dpid) -> http://127.0.0.1:$DASH_PORT  &  http://127.0.0.1:$BRAIN_PORT/brain"
fi

cat > "$LOG_DIR/active_ports.env" <<EOF
STRIX_CTF_ROUTER_PORT=$ROUTER_PORT
STRIX_CTF_DASHBOARD_PORT=$DASH_PORT
STRIX_CTF_BRAIN_PORT=$BRAIN_PORT
STRIX_ROUTER_PORT=$ROUTER_PORT
STRIX_DASHBOARD_PORT=$DASH_PORT
STRIX_BRAIN_PORT=$BRAIN_PORT
EOF

# Wait cleanly for HTTP readiness (up to 8s) using unified /health endpoints
for _ in $(seq 1 16); do
  r_ok="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$ROUTER_PORT/health" || echo 000)"
  d_ok="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$DASH_PORT/health" || echo 000)"
  b_ok="$(curl -s -o /dev/null -w '%{http_code}' --max-time 2 "http://127.0.0.1:$BRAIN_PORT/health" || echo 000)"
  if [[ "$r_ok" == "200" && "$d_ok" == "200" && "$b_ok" == "200" ]]; then
    break
  fi
  sleep 0.5
done

echo "  Health check http://127.0.0.1:$ROUTER_PORT/health -> HTTP ${r_ok:-000}"
echo "  Health check http://127.0.0.1:$DASH_PORT/health -> HTTP ${d_ok:-000}"
echo "  Health check http://127.0.0.1:$BRAIN_PORT/health -> HTTP ${b_ok:-000}"
