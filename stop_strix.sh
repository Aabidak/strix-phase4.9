#!/usr/bin/env bash
# ==============================================================================
# STRIX Phase 4.9 — Stop Local Services (scoped strictly to this STRIX_HOME)
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export STRIX_HOME="${STRIX_HOME:-$SCRIPT_DIR}"
LOG_DIR="$STRIX_HOME/logs"

for svc in router dashboard; do
  pid_file="$LOG_DIR/${svc}.pid"
  if [[ -f "$pid_file" ]]; then
    pid="$(cat "$pid_file" 2>/dev/null || true)"
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      sleep 0.5
      if kill -0 "$pid" 2>/dev/null; then
        kill -9 "$pid" 2>/dev/null || true
      fi
      echo "[STOP] Stopped $svc (PID $pid)"
    else
      echo "[INFO] $svc was not running (stale PID file cleaned)"
    fi
    rm -f "$pid_file"
  else
    echo "[INFO] $svc is not running"
  fi
done
