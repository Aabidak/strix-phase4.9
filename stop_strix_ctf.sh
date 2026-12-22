#!/usr/bin/env bash
# ==============================================================================
# STRIX Hybrid CTF V1 (V1.0.0) [Strix_Hybrid-CTF_V1] — Safe PID-Scoped Service Stopper
# Only stops processes launched from THIS $STRIX_CTF_HOME (verifies /proc cmdline).
# Never touches foreign processes or Enterprise services.
# ==============================================================================
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export STRIX_CTF_HOME="${STRIX_CTF_HOME:-$SCRIPT_DIR}"
export STRIX_HOME="$STRIX_CTF_HOME"
LOG_DIR="$STRIX_CTF_HOME/logs"

for svc in router dashboard; do
  pid_file="$LOG_DIR/${svc}.pid"
  if [[ -f "$pid_file" ]]; then
    pid="$(cat "$pid_file" 2>/dev/null || true)"
    if [[ -n "$pid" && "$pid" =~ ^[0-9]+$ ]] && kill -0 "$pid" 2>/dev/null; then
      if grep -qa "$STRIX_CTF_HOME" "/proc/$pid/cmdline" 2>/dev/null; then
        kill "$pid" 2>/dev/null || true
        sleep 0.5
        if kill -0 "$pid" 2>/dev/null && grep -qa "$STRIX_CTF_HOME" "/proc/$pid/cmdline" 2>/dev/null; then
          kill -9 "$pid" 2>/dev/null || true
        fi
        echo "[STOP] Stopped STRIX CTF $svc (PID $pid)"
      else
        echo "[SKIP] PID $pid does not belong to $STRIX_CTF_HOME (left untouched; stale PID file cleaned)"
      fi
    else
      echo "[INFO] $svc was not running (stale PID file cleaned)"
    fi
    rm -f "$pid_file"
  else
    echo "[INFO] $svc is not running"
  fi
done
rm -f "$LOG_DIR/active_ports.env"
